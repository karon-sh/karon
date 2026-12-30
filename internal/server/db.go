package server

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/karon-sh/karon/internal/version"
	_ "modernc.org/sqlite"
)

// Store wraps SQLite or PostgreSQL persistence for Karon's tech landscape & CVE inventory.
type Store struct {
	db               *sql.DB
	dialect          dbDialect
	kev              *KEVCatalog
	epss             *EPSSClient
	lastMetricsAt    atomic.Int64 // Unix seconds of last automatic post-ingest daily_metrics roll-up
	RollupsEnabled   bool
	OTelMetricsTTL   time.Duration
	rollupRefreshMu  sync.Mutex
	rollupStateMu    sync.Mutex
	rollupGlobalGen  uint64
	rollupGen        map[string]uint64
	rollupDirtyKnown map[string]bool
	rollupMeta       map[string]rollupCacheMeta
}

// OpenStore opens either a PostgreSQL database (when dbPathOrDSN starts with postgres:// or postgresql://)
// or an embedded zero-CGO SQLite database file (default for single-node & local deployments).
func OpenStore(dbPathOrDSN string) (*Store, error) {
	var (
		db      *sql.DB
		err     error
		dialect dbDialect
	)

	if isPostgresDSN(dbPathOrDSN) {
		dialect = dialectPostgres
		db, err = sql.Open("pgx", dbPathOrDSN)
		if err != nil {
			return nil, fmt.Errorf("open postgres: %w", err)
		}
		db.SetMaxOpenConns(25)
		db.SetMaxIdleConns(5)
		db.SetConnMaxLifetime(30 * time.Minute)
		pingCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err = db.PingContext(pingCtx)
		cancel()
		if err != nil {
			db.Close()
			return nil, fmt.Errorf("ping postgres: %w", err)
		}
	} else {
		dialect = dialectSQLite
		dsn := dbPathOrDSN
		if !strings.Contains(dsn, "?") {
			dsn += "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=auto_vacuum(INCREMENTAL)"
		}
		db, err = sql.Open("sqlite", dsn)
		if err != nil {
			return nil, fmt.Errorf("open sqlite %s: %w", dbPathOrDSN, err)
		}
		db.SetMaxOpenConns(1) // SQLite serializes writes cleanly with single writer conn
	}

	s := &Store{
		db:               db,
		dialect:          dialect,
		kev:              NewKEVCatalog(),
		epss:             NewEPSSClient(),
		RollupsEnabled:   true,
		OTelMetricsTTL:   defaultOTelMetricsTTL,
		rollupGen:        make(map[string]uint64),
		rollupDirtyKnown: make(map[string]bool),
		rollupMeta:       make(map[string]rollupCacheMeta),
	}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// EPSS returns the FIRST.org EPSS client attached to this store.
func (s *Store) EPSS() *EPSSClient {
	return s.epss
}

// Dialect returns the active storage backend ("sqlite" or "postgres").
func (s *Store) Dialect() string {
	if s.dialect == "" {
		return string(dialectSQLite)
	}
	return string(s.dialect)
}

// tenantRows wraps *sql.Rows so PostgreSQL queries automatically run inside a transaction
// scoped with `SET LOCAL app.current_tenant` (`is_local = true`) and commit cleanly on Close().
type tenantRows struct {
	*sql.Rows
	ownTx  *sql.Tx
	closed bool
}

func (r *tenantRows) Close() error {
	if r == nil {
		return nil
	}
	var err error
	if r.Rows != nil {
		err = r.Rows.Close()
	}
	if !r.closed && r.ownTx != nil {
		r.closed = true
		_ = r.ownTx.Commit()
	}
	return err
}

func (r *tenantRows) Next() bool {
	if r == nil || r.Rows == nil {
		return false
	}
	hasNext := r.Rows.Next()
	if !hasNext && !r.closed && r.ownTx != nil {
		_ = r.Close()
	}
	return hasNext
}

// tenantRow wraps *sql.Row so single-row PostgreSQL queries automatically run inside a transaction
// scoped with `SET LOCAL app.current_tenant` and commit immediately inside Scan().
type tenantRow struct {
	row   *sql.Row
	ownTx *sql.Tx
	err   error
}

func (r *tenantRow) Scan(dest ...any) error {
	if r.err != nil {
		if r.ownTx != nil {
			_ = r.ownTx.Rollback()
		}
		return r.err
	}
	err := r.row.Scan(dest...)
	if r.ownTx != nil {
		if err != nil && err != sql.ErrNoRows {
			_ = r.ownTx.Rollback()
		} else {
			_ = r.ownTx.Commit()
		}
	}
	return err
}

func (s *Store) exec(ctx context.Context, q string, args ...any) (sql.Result, error) {
	rq := rebindSQL(s.dialect, q)
	if s.dialect != dialectPostgres {
		return s.db.ExecContext(ctx, rq, args...)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := s.ApplyPostgresTenantSession(ctx, tx); err != nil {
		return nil, err
	}
	res, err := tx.ExecContext(ctx, rq, args...)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return res, nil
}

func (s *Store) query(ctx context.Context, q string, args ...any) (*tenantRows, error) {
	rq := rebindSQL(s.dialect, q)
	if s.dialect != dialectPostgres {
		rows, err := s.db.QueryContext(ctx, rq, args...)
		if err != nil {
			return nil, err
		}
		return &tenantRows{Rows: rows}, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	if err := s.ApplyPostgresTenantSession(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, rq, args...)
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return &tenantRows{Rows: rows, ownTx: tx}, nil
}

func (s *Store) queryRow(ctx context.Context, q string, args ...any) *tenantRow {
	rq := rebindSQL(s.dialect, q)
	if s.dialect != dialectPostgres {
		return &tenantRow{row: s.db.QueryRowContext(ctx, rq, args...)}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return &tenantRow{err: err}
	}
	if err := s.ApplyPostgresTenantSession(ctx, tx); err != nil {
		_ = tx.Rollback()
		return &tenantRow{err: err}
	}
	return &tenantRow{row: tx.QueryRowContext(ctx, rq, args...), ownTx: tx}
}

func (s *Store) txExec(ctx context.Context, tx *sql.Tx, q string, args ...any) (sql.Result, error) {
	return tx.ExecContext(ctx, rebindSQL(s.dialect, q), args...)
}

func (s *Store) txQueryRow(ctx context.Context, tx *sql.Tx, q string, args ...any) *sql.Row {
	return tx.QueryRowContext(ctx, rebindSQL(s.dialect, q), args...)
}

// KEV returns the CISA Known Exploited Vulnerabilities catalog attached to this store.
func (s *Store) KEV() *KEVCatalog {
	return s.kev
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	// Serialize concurrent multi-replica PostgreSQL startup migrations via a dedicated advisory lock connection.
	if s.dialect == dialectPostgres {
		conn, err := s.db.Conn(context.Background())
		if err == nil {
			defer conn.Close()
			if _, lerr := conn.ExecContext(context.Background(), `SELECT pg_advisory_lock(74616761726967)`); lerr == nil {
				defer func() { _, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock(74616761726967)`) }()
			}
		}
		for _, stmt := range schemaStatements(s.dialect) {
			if _, err := s.db.Exec(stmt); err != nil {
				return fmt.Errorf("migrate (%s): %w", s.dialect, err)
			}
		}
		// Idempotent column migrations for pre-existing databases
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN IF NOT EXISTS artifact_modified_at TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN IF NOT EXISTS is_unmapped INTEGER NOT NULL DEFAULT 0`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN IF NOT EXISTS listening_bindings_json TEXT NOT NULL DEFAULT '[]'`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN IF NOT EXISTS exposure TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN IF NOT EXISTS git_repo TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN IF NOT EXISTS git_commit TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN IF NOT EXISTS image_ref TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN IF NOT EXISTS image_spec TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN IF NOT EXISTS image_signed INTEGER NOT NULL DEFAULT -1`)
		_, _ = s.db.Exec(`ALTER TABLE components ADD COLUMN IF NOT EXISTS license_id TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE components ADD COLUMN IF NOT EXISTS license_risk TEXT NOT NULL DEFAULT 'unknown'`)
		_, _ = s.db.Exec(`ALTER TABLE components ADD COLUMN IF NOT EXISTS loaded_in_memory INTEGER NOT NULL DEFAULT 0`)
		_, _ = s.db.Exec(`ALTER TABLE snapshots ADD COLUMN IF NOT EXISTS sbom_sha256 TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS is_kev INTEGER NOT NULL DEFAULT 0`)
		_, _ = s.db.Exec(`ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS epss_score DOUBLE PRECISION NOT NULL DEFAULT 0`)
		_, _ = s.db.Exec(`ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS epss_percentile DOUBLE PRECISION NOT NULL DEFAULT 0`)
		_, _ = s.db.Exec(`ALTER TABLE tls_certs ADD COLUMN IF NOT EXISTS public_key_algo TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE tls_certs ADD COLUMN IF NOT EXISTS key_size_bits INTEGER NOT NULL DEFAULT 0`)
		_, _ = s.db.Exec(`ALTER TABLE tls_certs ADD COLUMN IF NOT EXISTS tls_version TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE tls_certs ADD COLUMN IF NOT EXISTS cipher_suite TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE tls_certs ADD COLUMN IF NOT EXISTS quantum_status TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE daily_metrics ADD COLUMN IF NOT EXISTS critical_cves INTEGER NOT NULL DEFAULT 0`)
		_, _ = s.db.Exec(`ALTER TABLE daily_metrics ADD COLUMN IF NOT EXISTS posture_findings INTEGER NOT NULL DEFAULT 0`)
		for _, tbl := range TenantScopedTables {
			_, _ = s.db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default'`, tbl))
			_, _ = s.db.Exec(fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_tenant ON %s(tenant_id)`, tbl, tbl))
		}
		s.recordSchemaMigration(context.Background())
		return nil
	}

	// SQLite: detect whether this is a brand-new database so we can commit all DDL in a single
	// transaction and skip redundant ALTER TABLE probes for columns already in schemaStatements.
	var existingTables int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='apps'`).Scan(&existingTables)
	isFreshDB := existingTables == 0

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("migrate begin (%s): %w", s.dialect, err)
	}
	defer tx.Rollback()

	for _, stmt := range schemaStatements(s.dialect) {
		if _, err := tx.Exec(stmt); err != nil {
			return fmt.Errorf("migrate (%s): %w", s.dialect, err)
		}
	}
	if !isFreshDB {
		// Idempotent column migrations for pre-existing SQLite databases
		_, _ = tx.Exec(`ALTER TABLE processes ADD COLUMN artifact_modified_at TEXT NOT NULL DEFAULT ''`)
		_, _ = tx.Exec(`ALTER TABLE processes ADD COLUMN is_unmapped INTEGER NOT NULL DEFAULT 0`)
		_, _ = tx.Exec(`ALTER TABLE processes ADD COLUMN listening_bindings_json TEXT NOT NULL DEFAULT '[]'`)
		_, _ = tx.Exec(`ALTER TABLE processes ADD COLUMN exposure TEXT NOT NULL DEFAULT ''`)
		_, _ = tx.Exec(`ALTER TABLE processes ADD COLUMN git_repo TEXT NOT NULL DEFAULT ''`)
		_, _ = tx.Exec(`ALTER TABLE processes ADD COLUMN git_commit TEXT NOT NULL DEFAULT ''`)
		_, _ = tx.Exec(`ALTER TABLE processes ADD COLUMN image_ref TEXT NOT NULL DEFAULT ''`)
		_, _ = tx.Exec(`ALTER TABLE processes ADD COLUMN image_spec TEXT NOT NULL DEFAULT ''`)
		_, _ = tx.Exec(`ALTER TABLE processes ADD COLUMN image_signed INTEGER NOT NULL DEFAULT -1`)
		_, _ = tx.Exec(`ALTER TABLE components ADD COLUMN license_id TEXT NOT NULL DEFAULT ''`)
		_, _ = tx.Exec(`ALTER TABLE components ADD COLUMN license_risk TEXT NOT NULL DEFAULT 'unknown'`)
		_, _ = tx.Exec(`ALTER TABLE components ADD COLUMN loaded_in_memory INTEGER NOT NULL DEFAULT 0`)
		_, _ = tx.Exec(`ALTER TABLE snapshots ADD COLUMN sbom_sha256 TEXT NOT NULL DEFAULT ''`)
		_, _ = tx.Exec(`ALTER TABLE vulnerabilities ADD COLUMN is_kev INTEGER NOT NULL DEFAULT 0`)
		_, _ = tx.Exec(`ALTER TABLE vulnerabilities ADD COLUMN epss_score REAL NOT NULL DEFAULT 0`)
		_, _ = tx.Exec(`ALTER TABLE vulnerabilities ADD COLUMN epss_percentile REAL NOT NULL DEFAULT 0`)
		_, _ = tx.Exec(`ALTER TABLE tls_certs ADD COLUMN public_key_algo TEXT NOT NULL DEFAULT ''`)
		_, _ = tx.Exec(`ALTER TABLE tls_certs ADD COLUMN key_size_bits INTEGER NOT NULL DEFAULT 0`)
		_, _ = tx.Exec(`ALTER TABLE tls_certs ADD COLUMN tls_version TEXT NOT NULL DEFAULT ''`)
		_, _ = tx.Exec(`ALTER TABLE tls_certs ADD COLUMN cipher_suite TEXT NOT NULL DEFAULT ''`)
		_, _ = tx.Exec(`ALTER TABLE tls_certs ADD COLUMN quantum_status TEXT NOT NULL DEFAULT ''`)
		_, _ = tx.Exec(`ALTER TABLE daily_metrics ADD COLUMN critical_cves INTEGER NOT NULL DEFAULT 0`)
		_, _ = tx.Exec(`ALTER TABLE daily_metrics ADD COLUMN posture_findings INTEGER NOT NULL DEFAULT 0`)
	}
	for _, tbl := range TenantScopedTables {
		if !isFreshDB {
			_, _ = tx.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default'`, tbl))
		}
		_, _ = tx.Exec(fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_tenant ON %s(tenant_id)`, tbl, tbl))
	}
	nowStr := time.Now().UTC().Format(time.RFC3339)
	_, _ = tx.Exec(`
		INSERT INTO schema_migrations (version, name, applied_at)
		VALUES (?, ?, ?)
		ON CONFLICT(version) DO NOTHING
	`, CurrentSchemaVersion, "v2.2.0_materialized_rollups_otel", nowStr)
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("migrate commit (%s): %w", s.dialect, err)
	}
	return nil
}

// --- Query Types & Methods for API / Web UI ---

type CountItem struct {
	Label string `json:"label"`
	Count int    `json:"count"`
}

type OverviewResponse struct {
	ServerVersion           string         `json:"server_version,omitempty"`
	TotalApps               int            `json:"total_apps"`
	TotalHosts              int            `json:"total_hosts"`
	TotalProcesses          int            `json:"total_processes"`
	TotalComponents         int            `json:"total_components"`
	TotalVulnInstances      int            `json:"total_vuln_instances"`
	UniqueCVEs              int            `json:"unique_cves"`
	KEVCount                int            `json:"kev_count"`
	ExploitableCVEs         int            `json:"exploitable_cves"`
	EOLProcesses            int            `json:"eol_processes"`
	EOLHosts                int            `json:"eol_hosts"`
	ShadowProcesses         int            `json:"shadow_processes"`
	LegacyProcesses         int            `json:"legacy_processes"`
	ExpiringCerts           int            `json:"expiring_certs"`
	ExpiredCerts            int            `json:"expired_certs"`
	RecentChanges           int            `json:"recent_changes"`
	HighRiskLicenses        int            `json:"high_risk_licenses"`
	PostureFindings         int            `json:"posture_findings"`
	ActiveVEXCount          int            `json:"active_vex_count"`
	QuantumVulnerableAssets int            `json:"quantum_vulnerable_assets,omitempty"`
	WeakCryptoAssets        int            `json:"weak_crypto_assets,omitempty"`
	AIAppsCount             int            `json:"ai_apps_count,omitempty"`
	MCPServersCount         int            `json:"mcp_servers_count,omitempty"`
	ActiveCampaigns         int            `json:"active_campaigns,omitempty"`
	StaleDeployTargets      int            `json:"stale_deploy_targets,omitempty"`
	SeverityCounts          map[string]int `json:"severity_counts"`
	RuntimeBreakdown        []CountItem    `json:"runtime_breakdown"`
	OSBreakdown             []CountItem    `json:"os_breakdown"`
	PlatformBreakdown       []CountItem    `json:"platform_breakdown"`
	EnvBreakdown            []CountItem    `json:"env_breakdown"`
	TopVulnerableApps       []AppSummary   `json:"top_vulnerable_apps"`
}

type AppSummary struct {
	ID                 string            `json:"id"`
	Name               string            `json:"name"`
	Environment        string            `json:"environment"`
	Team               string            `json:"team"`
	Owner              string            `json:"owner"`
	BusinessUnit       string            `json:"business_unit"`
	Criticality        string            `json:"criticality"`
	Tags               map[string]string `json:"tags"`
	LastSeenAt         string            `json:"last_seen_at"`
	HostCount          int               `json:"host_count"`
	ProcessCount       int               `json:"process_count"`
	ComponentCount     int               `json:"component_count"`
	Runtimes           []string          `json:"runtimes"`
	Platforms          []string          `json:"platforms"`
	VulnCounts         map[string]int    `json:"vuln_counts"`
	HasEOL             bool              `json:"has_eol"`
	HasShadow          bool              `json:"has_shadow"`
	OldestArtifactDays int               `json:"oldest_artifact_days"`
}

type ProcessView struct {
	ID                 int64    `json:"id"`
	AppID              string   `json:"app_id"`
	AppName            string   `json:"app_name"`
	Environment        string   `json:"environment"`
	Team               string   `json:"team"`
	BusinessUnit       string   `json:"business_unit"`
	HostID             string   `json:"host_id"`
	Hostname           string   `json:"hostname"`
	Platform           string   `json:"platform"`
	OSName             string   `json:"os_name"`
	OSDistro           string   `json:"os_distro"`
	OSVersion          string   `json:"os_version"`
	PID                int32    `json:"pid"`
	User               string   `json:"user"`
	Name               string   `json:"name"`
	Exe                string   `json:"exe"`
	Cmdline            string   `json:"cmdline"`
	Cwd                string   `json:"cwd"`
	ServedDir          string   `json:"served_dir"`
	Entrypoint         string   `json:"entrypoint"`
	Runtime            string   `json:"runtime"`
	RuntimeVersion     string   `json:"runtime_version"`
	RuntimeDetail      string   `json:"runtime_detail"`
	Framework          string   `json:"framework"`
	ListeningPorts     []uint32 `json:"listening_ports"`
	ListeningBindings  []string `json:"listening_bindings"`
	Exposure           string   `json:"exposure"`
	MemoryRSSMB        float64  `json:"memory_rss_mb"`
	ArtifactModifiedAt string   `json:"artifact_modified_at,omitempty"`
	ArtifactAgeDays    int      `json:"artifact_age_days"`
	IsUnmapped         bool     `json:"is_unmapped"`
	GitRepo            string   `json:"git_repo,omitempty"`
	GitCommit          string   `json:"git_commit,omitempty"`
	ImageRef           string   `json:"image_ref,omitempty"`
	ImageSpec          string   `json:"image_spec,omitempty"`
	ImageSigned        *bool    `json:"image_signed,omitempty"`
	EOLStatus          string   `json:"eol_status"`
	EOLDate            string   `json:"eol_date,omitempty"`
	LatestCycle        string   `json:"latest_cycle,omitempty"`
	OSEOLStatus        string   `json:"os_eol_status"`
	OSEOLDate          string   `json:"os_eol_date,omitempty"`
	OSLatestCycle      string   `json:"os_latest_cycle,omitempty"`
	LastSeenAt         string   `json:"last_seen_at"`
}

type ComponentView struct {
	ID             int64  `json:"id"`
	AppID          string `json:"app_id"`
	AppName        string `json:"app_name"`
	Environment    string `json:"environment"`
	HostID         string `json:"host_id"`
	Hostname       string `json:"hostname"`
	Type           string `json:"type"`
	Name           string `json:"name"`
	Version        string `json:"version"`
	PURL           string `json:"purl"`
	Ecosystem      string `json:"ecosystem"`
	SourceDir      string `json:"source_dir"`
	Scanner        string `json:"scanner"`
	License        string `json:"license,omitempty"`
	LicenseRisk    string `json:"license_risk,omitempty"`
	LoadedInMemory     bool   `json:"loaded_in_memory,omitempty"`
	StaticallyImported bool   `json:"statically_imported,omitempty"`
	VulnCount          int    `json:"vuln_count"`
	MaxSeverity    string `json:"max_severity"`
}

type HostSummary struct {
	ID            string   `json:"id"`
	Hostname      string   `json:"hostname"`
	OS            string   `json:"os"`
	OSName        string   `json:"os_name"`
	OSVersion     string   `json:"os_version"`
	OSDistro      string   `json:"os_distro"`
	KernelVersion string   `json:"kernel_version"`
	Arch          string   `json:"arch"`
	Platform      string   `json:"platform"`
	K8sNamespace  string   `json:"k8s_namespace,omitempty"`
	K8sPod        string   `json:"k8s_pod,omitempty"`
	K8sNode       string   `json:"k8s_node,omitempty"`
	IPAddresses   []string `json:"ip_addresses"`
	CPUs          int      `json:"cpus"`
	MemoryMB      uint64   `json:"memory_mb"`
	LastSeenAt    string   `json:"last_seen_at"`
	AppCount      int      `json:"app_count"`
	ProcessCount  int      `json:"process_count"`
	VulnCount     int      `json:"vuln_count"`
	Runtimes      []string `json:"runtimes"`
	OSEOLStatus   string   `json:"os_eol_status"`
	OSEOLDate     string   `json:"os_eol_date,omitempty"`
	OSLatestCycle string   `json:"os_latest_cycle,omitempty"`
}

type RuntimeMatrixRow struct {
	Runtime        string        `json:"runtime"`
	RuntimeVersion string        `json:"runtime_version"`
	EOLStatus      string        `json:"eol_status"`
	EOLDate        string        `json:"eol_date,omitempty"`
	LatestCycle    string        `json:"latest_cycle,omitempty"`
	InstanceCount  int           `json:"instance_count"`
	AppCount       int           `json:"app_count"`
	HostCount      int           `json:"host_count"`
	Apps           []string      `json:"apps"`
	Processes      []ProcessView `json:"processes"`
}

type VulnerabilitySummary struct {
	ID               string             `json:"id"`
	Aliases          []string           `json:"aliases"`
	Severity         string             `json:"severity"`
	CVSSScore        float64            `json:"cvss_score"`
	Summary          string             `json:"summary"`
	Details          string             `json:"details"`
	References       []string           `json:"references"`
	PublishedAt      string             `json:"published_at"`
	Source           string             `json:"source"`
	IsKEV            bool               `json:"is_kev"`
	EPSSScore        float64            `json:"epss_score"`
	EPSSPercentile   float64            `json:"epss_percentile"`
	Reachability       string             `json:"reachability"` // internet-exposed, network-exposed, local-only
	ConfirmedLoaded    bool               `json:"confirmed_loaded,omitempty"`
	StaticallyImported bool               `json:"statically_imported,omitempty"`
	VEXStatus          string             `json:"vex_status,omitempty"`
	VEXJustification string             `json:"vex_justification,omitempty"`
	VEXExpiresAt     string             `json:"vex_expires_at,omitempty"`
	IsSuppressed     bool               `json:"is_suppressed,omitempty"`
	AffectedApps     int                `json:"affected_apps"`
	AffectedHosts    int                `json:"affected_hosts"`
	BlastRadius      []VulnImpactTarget `json:"blast_radius"`
}

type VulnImpactTarget struct {
	AppID            string `json:"app_id"`
	AppName          string `json:"app_name"`
	Environment      string `json:"environment"`
	Team             string `json:"team"`
	HostID           string `json:"host_id"`
	Hostname         string `json:"hostname"`
	Platform         string `json:"platform"`
	Exposure           string `json:"exposure"`
	LoadedInMemory     bool   `json:"loaded_in_memory,omitempty"`
	StaticallyImported bool   `json:"statically_imported,omitempty"`
	VEXStatus          string `json:"vex_status,omitempty"`
	PackageName      string `json:"package_name"`
	InstalledVersion string `json:"installed_version"`
	FixedVersion     string `json:"fixed_version"`
	Ecosystem        string `json:"ecosystem"`
	SourceDir        string `json:"source_dir"`
	PURL             string `json:"purl"`
}

type AppDetailResponse struct {
	App             AppSummary             `json:"app"`
	Hosts           []HostSummary          `json:"hosts"`
	Processes       []ProcessView          `json:"processes"`
	Components      []ComponentView        `json:"components"`
	Vulnerabilities []VulnerabilitySummary `json:"vulnerabilities"`
	TLSCerts        []TLSCertView          `json:"tls_certs"`
}

// GetOverview returns org-wide landscape KPIs and charts.
func (s *Store) GetOverview(ctx context.Context) (*OverviewResponse, error) {
	if s.RollupsEnabled {
		return s.getOverviewFromRollup(ctx)
	}
	return s.getOverviewDirect(ctx)
}

func (s *Store) getOverviewDirect(ctx context.Context) (*OverviewResponse, error) {
	allApps, err := s.listAppsDirect(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	return s.getOverviewDirectWithApps(ctx, allApps)
}

func (s *Store) getOverviewDirectWithApps(ctx context.Context, allApps []AppSummary) (*OverviewResponse, error) {
	tenantID := TenantFromContext(ctx)
	ov := &OverviewResponse{
		ServerVersion:  version.Normalized(),
		SeverityCounts: map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0},
	}

	_ = s.queryRow(ctx, `
		SELECT
			(SELECT COUNT(*) FROM apps WHERE tenant_id = ?),
			(SELECT COUNT(*) FROM hosts WHERE tenant_id = ?),
			(SELECT COUNT(*) FROM processes WHERE tenant_id = ?),
			(SELECT COUNT(*) FROM components WHERE tenant_id = ?),
			(SELECT COUNT(*) FROM tls_certs WHERE tenant_id = ? AND (is_expired = 1 OR status = 'expired')),
			(SELECT COUNT(*) FROM tls_certs WHERE tenant_id = ? AND is_expired = 0 AND status IN ('expiring_soon', 'warning')),
			(SELECT COUNT(*) FROM change_events WHERE tenant_id = ?),
			(SELECT COUNT(*) FROM components WHERE tenant_id = ? AND license_risk = 'high'),
			(SELECT COUNT(*) FROM security_findings WHERE tenant_id = ?)
	`, tenantID, tenantID, tenantID, tenantID, tenantID, tenantID, tenantID, tenantID, tenantID).Scan(
		&ov.TotalApps, &ov.TotalHosts, &ov.TotalProcesses, &ov.TotalComponents,
		&ov.ExpiredCerts, &ov.ExpiringCerts, &ov.RecentChanges, &ov.HighRiskLicenses, &ov.PostureFindings,
	)

	// Severity counts across live deployed components
	rows, err := s.query(ctx, `
		SELECT v.severity, COUNT(DISTINCT v.id), COUNT(*)
		FROM components c
		JOIN component_vulnerabilities cv ON c.purl = cv.purl AND c.purl != ''
		JOIN vulnerabilities v ON cv.vuln_id = v.id
		WHERE c.tenant_id = ?
		GROUP BY v.severity
	`, tenantID)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var sev string
			var uniq, total int
			if err := rows.Scan(&sev, &uniq, &total); err == nil {
				ov.SeverityCounts[sev] += total
				ov.TotalVulnInstances += total
			}
		}
	}
	_ = s.queryRow(ctx, `
		SELECT COUNT(DISTINCT cv.vuln_id)
		FROM components c
		JOIN component_vulnerabilities cv ON c.purl = cv.purl AND c.purl != ''
		WHERE c.tenant_id = ?
	`, tenantID).Scan(&ov.UniqueCVEs)
	_ = s.queryRow(ctx, `
		SELECT COUNT(DISTINCT v.id)
		FROM components c
		JOIN component_vulnerabilities cv ON c.purl = cv.purl AND c.purl != ''
		JOIN vulnerabilities v ON cv.vuln_id = v.id
		WHERE c.tenant_id = ? AND v.is_kev = 1
	`, tenantID).Scan(&ov.KEVCount)
	_ = s.queryRow(ctx, `
		SELECT COUNT(DISTINCT v.id)
		FROM components c
		JOIN component_vulnerabilities cv ON c.purl = cv.purl AND c.purl != ''
		JOIN vulnerabilities v ON cv.vuln_id = v.id
		WHERE c.tenant_id = ? AND (v.is_kev = 1 OR v.epss_score >= 0.10)
	`, tenantID).Scan(&ov.ExploitableCVEs)
	if activeVEX, err := s.ActiveVEXMap(ctx); err == nil {
		ov.ActiveVEXCount = len(activeVEX)
	}

	ov.RuntimeBreakdown = s.queryCounts(ctx, `
		SELECT CASE WHEN runtime_version != '' THEN runtime || ' ' || runtime_version ELSE runtime END AS lbl, COUNT(*)
		FROM processes WHERE tenant_id = ? AND runtime != ''
		GROUP BY lbl ORDER BY COUNT(*) DESC LIMIT 12
	`, tenantID)
	ov.OSBreakdown = s.queryCounts(ctx, `
		SELECT TRIM(os_name || ' ' || os_version) AS lbl, COUNT(*)
		FROM hosts WHERE tenant_id = ? AND os_name != ''
		GROUP BY lbl ORDER BY COUNT(*) DESC LIMIT 10
	`, tenantID)
	ov.PlatformBreakdown = s.queryCounts(ctx, `
		SELECT platform, COUNT(*) FROM hosts WHERE tenant_id = ? AND platform != ''
		GROUP BY platform ORDER BY COUNT(*) DESC
	`, tenantID)
	ov.EnvBreakdown = s.queryCounts(ctx, `
		SELECT environment, COUNT(*) FROM apps WHERE tenant_id = ?
		GROUP BY environment ORDER BY COUNT(*) DESC
	`, tenantID)

	// Compute EOL, Shadow/Unmapped, and Legacy (>365d deployed age) counts
	allProcs, procsErr := s.queryProcesses(ctx, "")
	if procsErr == nil {
		for _, p := range allProcs {
			if p.EOLStatus == "eol" {
				ov.EOLProcesses++
			}
			if p.IsUnmapped {
				ov.ShadowProcesses++
			}
			if p.ArtifactAgeDays >= 365 {
				ov.LegacyProcesses++
			}
		}
	}
	allHosts, hostsErr := s.ListHosts(ctx, "")
	if hostsErr == nil {
		for _, h := range allHosts {
			if h.OSEOLStatus == "eol" {
				ov.EOLHosts++
			}
		}
	}

	topApps := make([]AppSummary, len(allApps))
	copy(topApps, allApps)
	sort.Slice(topApps, func(i, j int) bool {
		si := topApps[i].VulnCounts["CRITICAL"]*100 + topApps[i].VulnCounts["HIGH"]*10 + topApps[i].VulnCounts["MEDIUM"]
		if topApps[i].HasEOL {
			si += 5
		}
		sj := topApps[j].VulnCounts["CRITICAL"]*100 + topApps[j].VulnCounts["HIGH"]*10 + topApps[j].VulnCounts["MEDIUM"]
		if topApps[j].HasEOL {
			sj += 5
		}
		if si != sj {
			return si > sj
		}
		return topApps[i].Name < topApps[j].Name
	})
	if len(topApps) > 6 {
		topApps = topApps[:6]
	}
	ov.TopVulnerableApps = topApps

	if cbom, err := s.getCBOMReportWithData(ctx, AccessContext{}, allApps, allProcs, allHosts); err == nil && cbom != nil {
		ov.QuantumVulnerableAssets = cbom.Summary.QuantumVulnerableCount
		ov.WeakCryptoAssets = cbom.Summary.WeakClassicCount
	}
	if ai, err := s.getAIRadarWithData(ctx, AccessContext{}, allApps, allProcs, allHosts); err == nil && ai != nil {
		ov.AIAppsCount = ai.Summary.TotalAIApps
		ov.MCPServersCount = len(ai.MCPServers)
	}
	ov.ActiveCampaigns, ov.StaleDeployTargets = s.CampaignOverviewCounts(ctx, AccessContext{})

	return ov, nil
}

func (s *Store) queryCounts(ctx context.Context, q string, args ...any) []CountItem {
	items := []CountItem{}
	rows, err := s.query(ctx, q, args...)
	if err != nil {
		return items
	}
	defer rows.Close()
	for rows.Next() {
		var it CountItem
		if err := rows.Scan(&it.Label, &it.Count); err == nil {
			items = append(items, it)
		}
	}
	return items
}
