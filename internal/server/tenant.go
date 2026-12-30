package server

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

// DefaultTenantID is used across all single-tenant OSS deployments so zero configuration is required
// while enabling commercial multi-tenant control planes (e.g. karon-cloud) to import internal/server
// as a Go module with zero forks.
const DefaultTenantID = "default"

type tenantCtxKey struct{}

var reValidTenantID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// TenantResolver extracts a tenant identifier from an incoming HTTP request (e.g. subdomain, JWT claim,
// or API key mapping) when running Karon inside a multi-tenant control plane.
type TenantResolver func(r *http.Request) string

// TenantScopedTables lists every tenant-owned SQL table protected by Postgres Row-Level Security (RLS).
var TenantScopedTables = []string{
	"apps",
	"hosts",
	"processes",
	"components",
	"snapshots",
	"tls_certs",
	"change_events",
	"service_edges",
	"security_findings",
	"vex_statements",
	"agents",
	"enrollment_tokens",
	"daily_metrics",
	"federation_enclaves",
	"scim_users",
	"scim_groups",
	"scim_group_members",
	"intel_bundle_imports",
	"remediation_campaigns",
	"campaign_targets",
	"bot_actions",
	"vex_drafts",
	"fleet_overview_rollups",
	"app_summary_rollups",
	"topology_rollups",
	"otel_service_metrics",
}

// TenantUsageSummary reports live billable/quota resource counts for a single tenant workspace.
type TenantUsageSummary struct {
	TenantID        string `json:"tenant_id"`
	TotalHosts      int    `json:"total_hosts"`
	TotalApps       int    `json:"total_apps"`
	TotalProcesses  int    `json:"total_processes"`
	TotalComponents int    `json:"total_components"`
	TotalAgents     int    `json:"total_agents"`
	TotalSnapshots  int    `json:"total_snapshots"`
}

// TenantMeteringSnapshot provides a transparent billable workload breakdown for a tenant
// that excludes stale ephemeral Kubernetes/Docker pods dead beyond ephemeralPodCutoff
// so autoscaling bursts never overcharge SaaS customers.
type TenantMeteringSnapshot struct {
	TenantID              string `json:"tenant_id"`
	ActiveHosts           int    `json:"active_hosts"`            // VMs, bare metal, Windows, AIX, LinuxONE, plus active pods seen within cutoff
	ExcludedEphemeralPods int    `json:"excluded_ephemeral_pods"` // Dead k8s/docker pods older than cutoff ($0 billable)
	ServerlessWorkloads   int    `json:"serverless_workloads"`    // AWS Lambda, GCP Cloud Run/Functions, Azure Functions
	ManagedPaaSTargets    int    `json:"managed_paas_targets"`    // RDS/CloudSQL/Azure DB, ESXi/vCenter, IBM z/OS
	TotalBillableUnits    int    `json:"total_billable_units"`
	TotalApps             int    `json:"total_apps"`
	TotalComponents       int    `json:"total_components"`
}

// NormalizeTenantID validates and normalizes a tenant slug, falling back to DefaultTenantID.
func NormalizeTenantID(raw string) string {
	clean := strings.ToLower(strings.TrimSpace(raw))
	if clean == "" || !reValidTenantID.MatchString(clean) {
		return DefaultTenantID
	}
	return clean
}

// WithTenant attaches a normalized tenant ID to ctx.
func WithTenant(ctx context.Context, tenantID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, tenantCtxKey{}, NormalizeTenantID(tenantID))
}

// TenantFromContext extracts the active tenant ID from ctx, defaulting to DefaultTenantID in OSS single-tenant mode.
func TenantFromContext(ctx context.Context) string {
	if ctx == nil {
		return DefaultTenantID
	}
	if v, ok := ctx.Value(tenantCtxKey{}).(string); ok && v != "" {
		return NormalizeTenantID(v)
	}
	return DefaultTenantID
}

// GeneratePostgresRLSDDL returns idempotent PostgreSQL 16 Row-Level Security (RLS) DDL statements
// enforcing strict per-tenant data isolation using `current_setting('app.current_tenant', true)`.
// Includes FORCE ROW LEVEL SECURITY so table owners cannot inadvertently bypass isolation.
func GeneratePostgresRLSDDL() []string {
	stmts := make([]string, 0, len(TenantScopedTables)*4)
	for _, tbl := range TenantScopedTables {
		stmts = append(stmts,
			fmt.Sprintf(`ALTER TABLE %s ENABLE ROW LEVEL SECURITY`, tbl),
			fmt.Sprintf(`ALTER TABLE %s FORCE ROW LEVEL SECURITY`, tbl),
			fmt.Sprintf(`DROP POLICY IF EXISTS karon_tenant_isolation ON %s`, tbl),
			fmt.Sprintf(`CREATE POLICY karon_tenant_isolation ON %s USING (tenant_id = COALESCE(NULLIF(current_setting('app.current_tenant', true), ''), 'default')) WITH CHECK (tenant_id = COALESCE(NULLIF(current_setting('app.current_tenant', true), ''), 'default'))`, tbl),
		)
	}
	return stmts
}

// VerifiedClientCertTenant extracts a bound tenant slug from a verified mTLS peer certificate's
// OrganizationalUnit ("tenant:<slug>") if present.
func VerifiedClientCertTenant(r *http.Request) (string, bool) {
	if r == nil || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return "", false
	}
	leaf := r.TLS.VerifiedChains[0][0]
	for _, ou := range leaf.Subject.OrganizationalUnit {
		if strings.HasPrefix(ou, "tenant:") {
			slug := strings.TrimPrefix(ou, "tenant:")
			if norm := NormalizeTenantID(slug); norm != "" && norm == strings.ToLower(strings.TrimSpace(slug)) {
				return norm, true
			}
		}
	}
	return "", false
}

// CountTenantHosts returns the number of active hosts belonging to the tenant in ctx.
func (s *Store) CountTenantHosts(ctx context.Context) (int, error) {
	tid := TenantFromContext(ctx)
	var cnt int
	err := s.queryRow(ctx, `SELECT COUNT(*) FROM hosts WHERE tenant_id = ?`, tid).Scan(&cnt)
	return cnt, err
}

// HostExistsForTenant returns true if hostID is already registered under the tenant in ctx.
func (s *Store) HostExistsForTenant(ctx context.Context, hostID string) (bool, error) {
	tid := TenantFromContext(ctx)
	var cnt int
	err := s.queryRow(ctx, `SELECT COUNT(*) FROM hosts WHERE tenant_id = ? AND id = ?`, tid, hostID).Scan(&cnt)
	return cnt > 0, err
}

// GetTenantUsage returns live resource counts for the active tenant in ctx.
func (s *Store) GetTenantUsage(ctx context.Context) (*TenantUsageSummary, error) {
	tid := TenantFromContext(ctx)
	u := &TenantUsageSummary{TenantID: tid}
	err := s.queryRow(ctx, `
		SELECT
			(SELECT COUNT(*) FROM hosts WHERE tenant_id = ?),
			(SELECT COUNT(*) FROM apps WHERE tenant_id = ?),
			(SELECT COUNT(*) FROM processes WHERE tenant_id = ?),
			(SELECT COUNT(*) FROM components WHERE tenant_id = ?),
			(SELECT COUNT(*) FROM agents WHERE tenant_id = ?),
			(SELECT COUNT(*) FROM snapshots WHERE tenant_id = ?)
	`, tid, tid, tid, tid, tid, tid).Scan(
		&u.TotalHosts, &u.TotalApps, &u.TotalProcesses, &u.TotalComponents, &u.TotalAgents, &u.TotalSnapshots,
	)
	if err != nil {
		return nil, fmt.Errorf("tenant usage query: %w", err)
	}
	return u, nil
}

// GetTenantMeteringSnapshot computes billable active workloads for the active tenant in ctx,
// excluding ephemeral kubernetes/docker pods whose last_seen_at is older than ephemeralPodCutoff (default 2h).
func (s *Store) GetTenantMeteringSnapshot(ctx context.Context, ephemeralPodCutoff time.Duration) (*TenantMeteringSnapshot, error) {
	if ephemeralPodCutoff <= 0 {
		ephemeralPodCutoff = 2 * time.Hour
	}
	tid := TenantFromContext(ctx)
	cutoff := time.Now().UTC().Add(-ephemeralPodCutoff)
	snap := &TenantMeteringSnapshot{TenantID: tid}

	rows, err := s.query(ctx, `SELECT platform, last_seen_at FROM hosts WHERE tenant_id = ?`, tid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var platform, lastSeenRaw string
		if err := rows.Scan(&platform, &lastSeenRaw); err != nil {
			return nil, fmt.Errorf("scan tenant host metering row: %w", err)
		}
		p := strings.ToLower(strings.TrimSpace(platform))
		switch p {
		case "kubernetes", "docker":
			if ts, perr := time.Parse(time.RFC3339, lastSeenRaw); perr == nil && ts.Before(cutoff) {
				snap.ExcludedEphemeralPods++
				continue
			}
			snap.ActiveHosts++
		case "aws-lambda", "gcp-cloud-functions", "gcp-cloud-run", "azure-functions", "serverless":
			snap.ServerlessWorkloads++
		case "aws-paas", "gcp-paas", "azure-paas", "vmware-esxi", "vmware-vcenter", "ibm-zos", "zosmf":
			snap.ManagedPaaSTargets++
		default:
			snap.ActiveHosts++
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	snap.TotalBillableUnits = snap.ActiveHosts + snap.ServerlessWorkloads + snap.ManagedPaaSTargets
	if err := s.queryRow(ctx, `
		SELECT
			(SELECT COUNT(*) FROM apps WHERE tenant_id = ?),
			(SELECT COUNT(*) FROM components WHERE tenant_id = ?)
	`, tid, tid).Scan(&snap.TotalApps, &snap.TotalComponents); err != nil {
		return nil, fmt.Errorf("count tenant apps/components: %w", err)
	}
	return snap, nil
}

// ApplyPostgresTenantSession scopes a PostgreSQL transaction to the active tenant in ctx via SET LOCAL.
// On SQLite, this is a safe no-op.
func (s *Store) ApplyPostgresTenantSession(ctx context.Context, tx *sql.Tx) error {
	if s.dialect != dialectPostgres || tx == nil {
		return nil
	}
	tid := TenantFromContext(ctx)
	_, err := tx.ExecContext(ctx, `SELECT set_config('app.current_tenant', $1, true)`, tid)
	return err
}

// EnsurePostgresRLS enables PostgreSQL Row-Level Security policies across all tenant-scoped tables.
// On SQLite this returns nil cleanly.
func (s *Store) EnsurePostgresRLS(ctx context.Context) error {
	if s.dialect != dialectPostgres {
		return nil
	}
	for _, stmt := range GeneratePostgresRLSDDL() {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("apply postgres RLS (%s): %w", stmt, err)
		}
	}
	return nil
}

// EnablePostgresRLS is a convenience alias for EnsurePostgresRLS matching the Karon Cloud Architecture Blueprint.
func (s *Store) EnablePostgresRLS(ctx context.Context) error {
	return s.EnsurePostgresRLS(ctx)
}

// WithTenantTx executes fn inside a transaction bound to the active tenant via PostgreSQL SET LOCAL app.current_tenant.
func (s *Store) WithTenantTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.ApplyPostgresTenantSession(ctx, tx); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// PruneStaleDataForTenant enforces per-tenant host/pod TTLs and historical snapshot retention windows
// (e.g. 7d Free / 90d Pro / 365d Enterprise in Karon Cloud) without affecting any sibling tenant.
func (s *Store) PruneStaleDataForTenant(ctx context.Context, tenantID string, hostTTL, podTTL, snapshotRetention time.Duration) (PruneResult, error) {
	var res PruneResult
	tid := NormalizeTenantID(tenantID)
	now := time.Now().UTC()

	err := s.WithTenantTx(WithTenant(ctx, tid), func(tx *sql.Tx) error {
		if podTTL > 0 {
			podCutoff := now.Add(-podTTL).Format(time.RFC3339)
			for _, stmt := range []string{
				`DELETE FROM processes WHERE tenant_id = ? AND host_id IN (SELECT id FROM hosts WHERE tenant_id = ? AND platform IN ('kubernetes', 'docker') AND last_seen_at < ?)`,
				`DELETE FROM components WHERE tenant_id = ? AND host_id IN (SELECT id FROM hosts WHERE tenant_id = ? AND platform IN ('kubernetes', 'docker') AND last_seen_at < ?)`,
				`DELETE FROM tls_certs WHERE tenant_id = ? AND host_id IN (SELECT id FROM hosts WHERE tenant_id = ? AND platform IN ('kubernetes', 'docker') AND last_seen_at < ?)`,
				`DELETE FROM service_edges WHERE tenant_id = ? AND source_host_id IN (SELECT id FROM hosts WHERE tenant_id = ? AND platform IN ('kubernetes', 'docker') AND last_seen_at < ?)`,
				`DELETE FROM security_findings WHERE tenant_id = ? AND host_id IN (SELECT id FROM hosts WHERE tenant_id = ? AND platform IN ('kubernetes', 'docker') AND last_seen_at < ?)`,
			} {
				if _, err := s.txExec(ctx, tx, stmt, tid, tid, podCutoff); err != nil {
					return err
				}
			}
			r, err := s.txExec(ctx, tx, `DELETE FROM hosts WHERE tenant_id = ? AND platform IN ('kubernetes', 'docker') AND last_seen_at < ?`, tid, podCutoff)
			if err != nil {
				return err
			}
			if n, _ := r.RowsAffected(); n > 0 {
				res.PrunedHosts += n
			}
		}
		if hostTTL > 0 {
			hostCutoff := now.Add(-hostTTL).Format(time.RFC3339)
			for _, stmt := range []string{
				`DELETE FROM processes WHERE tenant_id = ? AND host_id IN (SELECT id FROM hosts WHERE tenant_id = ? AND last_seen_at < ?)`,
				`DELETE FROM components WHERE tenant_id = ? AND host_id IN (SELECT id FROM hosts WHERE tenant_id = ? AND last_seen_at < ?)`,
				`DELETE FROM tls_certs WHERE tenant_id = ? AND host_id IN (SELECT id FROM hosts WHERE tenant_id = ? AND last_seen_at < ?)`,
				`DELETE FROM service_edges WHERE tenant_id = ? AND source_host_id IN (SELECT id FROM hosts WHERE tenant_id = ? AND last_seen_at < ?)`,
				`DELETE FROM security_findings WHERE tenant_id = ? AND host_id IN (SELECT id FROM hosts WHERE tenant_id = ? AND last_seen_at < ?)`,
			} {
				if _, err := s.txExec(ctx, tx, stmt, tid, tid, hostCutoff); err != nil {
					return err
				}
			}
			r, err := s.txExec(ctx, tx, `DELETE FROM hosts WHERE tenant_id = ? AND last_seen_at < ?`, tid, hostCutoff)
			if err != nil {
				return err
			}
			if n, _ := r.RowsAffected(); n > 0 {
				res.PrunedHosts += n
			}
		}
		if snapshotRetention > 0 {
			evRetention := snapshotRetention
			if evRetention < 7*24*time.Hour {
				evRetention = 7 * 24 * time.Hour
			}
			evCutoff := now.Add(-evRetention).Format(time.RFC3339)
			if _, err := s.txExec(ctx, tx, `DELETE FROM change_events WHERE tenant_id = ? AND occurred_at < ?`, tid, evCutoff); err != nil {
				return err
			}
		}
		if res.PrunedHosts > 0 {
			r, err := s.txExec(ctx, tx, `
				DELETE FROM apps
				WHERE tenant_id = ?
				  AND NOT EXISTS (SELECT 1 FROM processes p WHERE p.tenant_id = apps.tenant_id AND p.app_id = apps.id)
				  AND NOT EXISTS (SELECT 1 FROM components c WHERE c.tenant_id = apps.tenant_id AND c.app_id = apps.id)
			`, tid)
			if err != nil {
				return err
			}
			if n, _ := r.RowsAffected(); n > 0 {
				res.PrunedApps = n
			}
		}
		if snapshotRetention > 0 {
			snapCutoff := now.Add(-snapshotRetention).Format(time.RFC3339)
			r, err := s.txExec(ctx, tx, `
				DELETE FROM snapshots
				WHERE tenant_id = ? AND collected_at < ?
				  AND id NOT IN (SELECT MAX(id) FROM snapshots WHERE tenant_id = ? GROUP BY app_id, host_id)
			`, tid, snapCutoff, tid)
			if err != nil {
				return err
			}
			if n, _ := r.RowsAffected(); n > 0 {
				res.PrunedSnapshots = n
			}
		}
		return nil
	})
	if err == nil && (res.PrunedHosts > 0 || res.PrunedApps > 0) {
		s.MarkRollupsDirty(WithTenant(ctx, tid))
	}
	return res, err
}

// SharedIntelCacheSummary reports aggregate counts in the global shared CVE/KEV/EPSS tables
// (contains zero tenant-identifying rows).
type SharedIntelCacheSummary struct {
	CachedVulnerabilities int `json:"cached_vulnerabilities"`
	CachedPURLLinks       int `json:"cached_purl_links"`
	CachedKEVCount        int `json:"cached_kev_count"`
	CachedEPSSCount       int `json:"cached_epss_count"`
}

// GetSharedIntelCacheSummary inspects the global shared intelligence cache tables.
func (s *Store) GetSharedIntelCacheSummary(ctx context.Context) (*SharedIntelCacheSummary, error) {
	out := &SharedIntelCacheSummary{}
	err := s.queryRow(ctx, `
		SELECT
			(SELECT COUNT(*) FROM vulnerabilities),
			(SELECT COUNT(*) FROM component_vulnerabilities),
			(SELECT COUNT(*) FROM vulnerabilities WHERE is_kev = 1),
			(SELECT COUNT(*) FROM vulnerabilities WHERE epss_score > 0)
	`).Scan(&out.CachedVulnerabilities, &out.CachedPURLLinks, &out.CachedKEVCount, &out.CachedEPSSCount)
	if err != nil {
		return nil, fmt.Errorf("shared intel cache summary query: %w", err)
	}
	return out, nil
}

// ListTenantQueryableComponents returns distinct PURL components for a single tenant inside a
// PostgreSQL RLS-scoped transaction (`SET LOCAL app.current_tenant`), enabling multi-tenant
// control planes to build a deduplicated fleet-wide PURL union under FORCE ROW LEVEL SECURITY.
func (s *Store) ListTenantQueryableComponents(ctx context.Context, tenantID string) ([]DistinctQueryComponent, error) {
	tid := NormalizeTenantID(tenantID)
	var list []DistinctQueryComponent
	err := s.WithTenantTx(WithTenant(ctx, tid), func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, rebindSQL(s.dialect, `
			SELECT DISTINCT type, purl, ecosystem, name, version
			FROM components
			WHERE tenant_id = ? AND purl != '' AND type IN ('library', 'framework', 'operating-system')
		`), tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c DistinctQueryComponent
			if rows.Scan(&c.Type, &c.PURL, &c.Ecosystem, &c.Name, &c.Version) == nil {
				list = append(list, c)
			}
		}
		return rows.Err()
	})
	return list, err
}

// SnapshotHostID derives the canonical host identifier used by IngestSnapshot.
func SnapshotHostID(snap *model.Snapshot) string {
	if snap == nil {
		return ""
	}
	if snap.Host.MachineID != "" {
		return snap.Host.MachineID
	}
	if snap.Host.Hostname != "" {
		return snap.Host.Hostname
	}
	return snap.AgentID
}

// ListTenants returns distinct tenant_ids currently present in the store (always includes DefaultTenantID when data exists).
func (s *Store) ListTenants(ctx context.Context) ([]string, error) {
	rows, err := s.query(ctx, `SELECT DISTINCT tenant_id FROM apps ORDER BY tenant_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var tid string
		if err := rows.Scan(&tid); err != nil {
			return nil, err
		}
		if tid != "" {
			out = append(out, tid)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return []string{DefaultTenantID}, nil
	}
	return out, nil
}
