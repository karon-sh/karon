package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/karon-sh/karon/internal/server"
	"github.com/karon-sh/karon/internal/version"
)

type serverConfig struct {
	showVersion       bool
	addr              string
	dbPath            string
	apiKey            string
	readAPIKey        string
	corsOrigin        string
	webhookURL        string
	policyFile        string
	complianceFile    string
	rbacFile          string
	auditLog          string
	tlsCert           string
	tlsKey            string
	tlsClientCA       string
	mtlsRequireAgent  bool
	mcpStdio          bool
	backupPath        string
	oidcIssuer        string
	oidcProvider      string
	oidcClientID      string
	oidcClientSecret  string
	oidcRedirectURL   string
	oidcAllowedDom    string
	otlpEndpoint      string
	otlpHeaders       string
	otlpInterval      time.Duration
	digestInterval    time.Duration
	dxSyncInterval    time.Duration
	snowSyncInterval  time.Duration
	alertCooldown     time.Duration
	enrollCACert      string
	enrollCAKey       string
	scimToken         string
	hubURL            string
	hubEnclaveID      string
	hubRegion         string
	hubAPIKey         string
	hubSigningSecret  string
	hubSyncInterval   time.Duration
	enablePostgresRLS bool
	offline           bool
	intelKeygenDir    string
	exportIntelBundle string
	importIntelBundle string
	importIntelOnly   bool
	intelSigningKey   string
	intelVerifyPubKey string
	webDir            string
	seedDemo          bool
	enableGrype       bool
	cveSyncInterval   time.Duration
	eolSyncInterval   time.Duration
	podTTL            time.Duration
	hostTTL           time.Duration
	snapshotRetention time.Duration
	vexDraftMinDays           int
	vexDraftMinSnaps          int
	enableMaterializedRollups bool
	otelMetricsTTL            time.Duration
}

func envIntFrom(getenv func(string) string, key string, fallback int) int {
	if raw := strings.TrimSpace(getenv(key)); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			return n
		}
	}
	return fallback
}

func envBoolFrom(getenv func(string) string, key string) bool {
	v := strings.ToLower(strings.TrimSpace(getenv(key)))
	return v == "true" || v == "1" || v == "yes"
}

func envDurationFrom(getenv func(string) string, key string, fallback time.Duration) time.Duration {
	if raw := getenv(key); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil {
			return d
		}
	}
	return fallback
}

func firstEnvFrom(getenv func(string) string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func parseAllowedDomains(raw string) []string {
	var allowedDomains []string
	if raw == "" {
		return nil
	}
	for _, d := range strings.Split(raw, ",") {
		if clean := strings.TrimSpace(d); clean != "" {
			allowedDomains = append(allowedDomains, clean)
		}
	}
	return allowedDomains
}

func buildLLMConfig(getenv func(string) string) server.LLMConfig {
	llmAPIKey := getenv("KARON_LLM_API_KEY")
	llmProvider := getenv("KARON_LLM_PROVIDER")
	if llmAPIKey == "" {
		if k := getenv("GEMINI_API_KEY"); k != "" {
			llmAPIKey = k
			if llmProvider == "" {
				llmProvider = "gemini"
			}
		} else if k := getenv("OPENAI_API_KEY"); k != "" {
			llmAPIKey = k
			if llmProvider == "" {
				llmProvider = "openai"
			}
		}
	}
	return server.LLMConfig{
		Provider: llmProvider,
		APIKey:   llmAPIKey,
		Endpoint: getenv("KARON_LLM_ENDPOINT"),
		Model:    getenv("KARON_LLM_MODEL"),
	}
}

func formatListenURL(addr string, tlsEnabled bool) string {
	scheme := "http"
	if tlsEnabled {
		scheme = "https"
	}
	if len(addr) > 0 && addr[0] == ':' {
		return scheme + "://localhost" + addr
	}
	return scheme + "://" + addr
}

func parseServerConfig(args []string, getenv func(string) string) (*serverConfig, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	defaultAddr := ":8080"
	if p := getenv("PORT"); p != "" {
		defaultAddr = ":" + p
	}
	defaultDB := "karon.db"
	if v := getenv("KARON_DB"); v != "" {
		defaultDB = v
	}
	defaultSeed := getenv("KARON_SEED_DEMO") == "true" || getenv("KARON_SEED_DEMO") == "1"
	defaultGrype := true
	if v := getenv("KARON_ENABLE_GRYPE"); v == "false" || v == "0" {
		defaultGrype = false
	}
	defaultMaterializedRollups := true
	if v := strings.ToLower(strings.TrimSpace(getenv("KARON_ENABLE_MATERIALIZED_ROLLUPS"))); v == "false" || v == "0" || v == "no" {
		defaultMaterializedRollups = false
	}

	defaultPodTTL := 2 * time.Hour
	defaultHostTTL := 72 * time.Hour
	if defaultSeed {
		// Keep demo seeded hosts alive indefinitely unless explicitly overridden
		defaultPodTTL = 0
		defaultHostTTL = 0
	}

	fs := flag.NewFlagSet("karon-server", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	cfg := &serverConfig{}
	fs.BoolVar(&cfg.showVersion, "version", false, "Print karon-server version and exit")
	fs.StringVar(&cfg.addr, "addr", defaultAddr, "HTTP listen address (defaults to :$PORT or :8080)")
	fs.StringVar(&cfg.dbPath, "db", defaultDB, "SQLite file path or PostgreSQL DSN (postgres://user:pass@host:5432/karon)")
	fs.StringVar(&cfg.apiKey, "api-key", getenv("KARON_API_KEY"), "Optional Bearer token required for agent ingestion")
	fs.StringVar(&cfg.readAPIKey, "read-api-key", getenv("KARON_READ_API_KEY"), "Optional Bearer token required for read APIs, /metrics, and manual CVE sync")
	fs.StringVar(&cfg.corsOrigin, "cors-origin", getenv("KARON_CORS_ORIGIN"), "Optional Access-Control-Allow-Origin value (empty disables cross-origin CORS)")
	fs.StringVar(&cfg.webhookURL, "webhook-url", getenv("KARON_WEBHOOK_URL"), "Optional Slack/Teams/JSON webhook URL for new CRITICAL & CISA KEV alerts")
	fs.StringVar(&cfg.policyFile, "policy-file", getenv("KARON_POLICY_FILE"), "Optional YAML file defining custom runtime governance policy rules")
	fs.StringVar(&cfg.complianceFile, "compliance-file", getenv("KARON_COMPLIANCE_FILE"), "Optional YAML file defining custom compliance frameworks and controls")
	fs.StringVar(&cfg.rbacFile, "rbac-file", getenv("KARON_RBAC_FILE"), "Optional YAML file mapping Google SSO users/domains to RBAC roles & teams")
	fs.StringVar(&cfg.auditLog, "audit-log", getenv("KARON_AUDIT_LOG"), "Optional path for append-only SHA-256 hash-chained JSONL SIEM audit log")
	fs.StringVar(&cfg.tlsCert, "tls-cert", getenv("KARON_TLS_CERT"), "Optional server TLS certificate PEM path (enables HTTPS)")
	fs.StringVar(&cfg.tlsKey, "tls-key", getenv("KARON_TLS_KEY"), "Optional server TLS private key PEM path (enables HTTPS)")
	fs.StringVar(&cfg.tlsClientCA, "tls-client-ca", getenv("KARON_TLS_CLIENT_CA"), "Optional CA certificate PEM path to verify agent mTLS client certificates")
	fs.BoolVar(&cfg.mtlsRequireAgent, "mtls-require-agent", getenv("KARON_MTLS_REQUIRE_AGENT") == "true" || getenv("KARON_MTLS_REQUIRE_AGENT") == "1", "Require a valid mTLS client certificate on agent ingest & CI gate endpoints")
	fs.BoolVar(&cfg.mcpStdio, "mcp-stdio", false, "Run read-only Model Context Protocol (MCP) JSON-RPC server over stdin/stdout and exit")
	fs.StringVar(&cfg.backupPath, "backup", "", "Write a consistent SQLite hot backup (VACUUM INTO) to this path and exit")
	fs.StringVar(&cfg.oidcIssuer, "oidc-issuer", getenv("KARON_OIDC_ISSUER"), "Optional OIDC Discovery issuer URL (Google, Microsoft Entra ID, Okta, Keycloak)")
	fs.StringVar(&cfg.oidcProvider, "oidc-provider", getenv("KARON_OIDC_PROVIDER"), "Optional OIDC provider label override (google, entra, okta, oidc)")
	fs.StringVar(&cfg.oidcClientID, "oidc-client-id", firstEnvFrom(getenv, "KARON_OIDC_CLIENT_ID", "KARON_GOOGLE_CLIENT_ID"), "Optional OIDC client ID")
	fs.StringVar(&cfg.oidcClientSecret, "oidc-client-secret", firstEnvFrom(getenv, "KARON_OIDC_CLIENT_SECRET", "KARON_GOOGLE_CLIENT_SECRET"), "Optional OIDC client secret")
	fs.StringVar(&cfg.oidcRedirectURL, "oidc-redirect-url", firstEnvFrom(getenv, "KARON_OIDC_REDIRECT_URL", "KARON_GOOGLE_REDIRECT_URL"), "Optional OIDC callback redirect URL")
	fs.StringVar(&cfg.oidcAllowedDom, "oidc-allowed-domains", firstEnvFrom(getenv, "KARON_OIDC_ALLOWED_DOMAINS", "KARON_GOOGLE_ALLOWED_DOMAINS"), "Optional comma-separated allowed OIDC email domains")
	fs.StringVar(&cfg.otlpEndpoint, "otlp-endpoint", getenv("KARON_OTLP_ENDPOINT"), "Optional OpenTelemetry OTLP/HTTP endpoint (e.g. http://otel-collector:4318/v1/metrics)")
	fs.StringVar(&cfg.otlpHeaders, "otlp-headers", getenv("KARON_OTLP_HEADERS"), "Optional comma-separated OTLP HTTP headers (e.g. Authorization=Bearer xxx)")
	fs.DurationVar(&cfg.otlpInterval, "otlp-interval", envDurationFrom(getenv, "KARON_OTLP_INTERVAL", 60*time.Second), "OpenTelemetry OTLP metrics export interval")
	fs.DurationVar(&cfg.digestInterval, "digest-interval", envDurationFrom(getenv, "KARON_DIGEST_INTERVAL", 0), "Optional scheduled Slack executive digest interval (e.g. 168h for weekly; 0 disabled)")
	fs.DurationVar(&cfg.dxSyncInterval, "dx-sync-interval", envDurationFrom(getenv, "KARON_DX_SYNC_INTERVAL", 0), "Optional scheduled GetDX catalog sync interval with HA advisory lock (e.g. 1h; 0 disabled)")
	fs.DurationVar(&cfg.snowSyncInterval, "servicenow-sync-interval", envDurationFrom(getenv, "KARON_SERVICENOW_SYNC_INTERVAL", 0), "Optional scheduled ServiceNow CMDB/Incident sync interval with HA advisory lock (e.g. 1h; 0 disabled)")
	fs.DurationVar(&cfg.alertCooldown, "alert-cooldown", envDurationFrom(getenv, "KARON_ALERT_COOLDOWN", 6*time.Hour), "Per-finding deduplication cooldown for real-time KEV, shadow drift, TLS & mTLS webhook alerts")
	fs.StringVar(&cfg.enrollCACert, "enroll-ca-cert", getenv("KARON_ENROLL_CA_CERT"), "Optional CA cert PEM path for 1-click agent enrollment & automated mTLS cert rotation (auto-generated if missing)")
	fs.StringVar(&cfg.enrollCAKey, "enroll-ca-key", getenv("KARON_ENROLL_CA_KEY"), "Optional CA private key PEM path for 1-click agent enrollment & automated mTLS cert rotation")
	fs.StringVar(&cfg.scimToken, "scim-token", getenv("KARON_SCIM_TOKEN"), "Optional Bearer token enabling SCIM 2.0 /scim/v2/Users & /Groups dynamic RBAC sync")
	fs.StringVar(&cfg.hubURL, "hub-url", getenv("KARON_HUB_URL"), "Optional central Karon hub URL for multi-enclave spoke relay delta rollups")
	fs.StringVar(&cfg.hubEnclaveID, "hub-enclave-id", getenv("KARON_HUB_ENCLAVE_ID"), "Unique enclave identifier when relaying signed rollups to a central hub")
	fs.StringVar(&cfg.hubRegion, "hub-region", getenv("KARON_HUB_REGION"), "Optional enclave region/zone label (e.g. pci-cde-eu, mainframe-dmz)")
	fs.StringVar(&cfg.hubAPIKey, "hub-api-key", getenv("KARON_HUB_API_KEY"), "Optional Bearer API key when shipping rollups to central hub")
	fs.StringVar(&cfg.hubSigningSecret, "hub-signing-secret", getenv("KARON_HUB_SIGNING_SECRET"), "HMAC-SHA256 shared secret signing/verifying multi-enclave federation rollups")
	fs.DurationVar(&cfg.hubSyncInterval, "hub-sync-interval", envDurationFrom(getenv, "KARON_HUB_SYNC_INTERVAL", 5*time.Minute), "Spoke-to-hub signed delta rollup interval when --hub-url is set")
	fs.BoolVar(&cfg.enablePostgresRLS, "enable-postgres-rls", getenv("KARON_ENABLE_POSTGRES_RLS") == "true" || getenv("KARON_ENABLE_POSTGRES_RLS") == "1", "Enable PostgreSQL Row-Level Security (RLS) tenant_id isolation policies on startup")
	fs.BoolVar(&cfg.offline, "offline", getenv("KARON_OFFLINE") == "true" || getenv("KARON_OFFLINE") == "1", "Strict air-gapped mode: disable all outbound OSV.dev, CISA KEV, EPSS, endoflife.date, and Grype DB network fetches")
	fs.StringVar(&cfg.intelKeygenDir, "intel-keygen", "", "Generate an Ed25519 signing/verification keypair for offline intel bundles in this directory and exit")
	fs.StringVar(&cfg.exportIntelBundle, "export-intel-bundle", "", "Export a gzipped offline intel bundle (OSV, KEV, EPSS, EOL) to this file path and exit")
	fs.StringVar(&cfg.importIntelBundle, "import-intel-bundle", "", "Import a gzipped offline intel bundle file into the database on startup")
	fs.BoolVar(&cfg.importIntelOnly, "import-intel-only", false, "Exit immediately after completing --import-intel-bundle")
	fs.StringVar(&cfg.intelSigningKey, "intel-signing-key", getenv("KARON_INTEL_SIGNING_KEY"), "Optional Ed25519 private key PEM path for signing exported offline intel bundles")
	fs.StringVar(&cfg.intelVerifyPubKey, "intel-verify-pubkey", getenv("KARON_INTEL_VERIFY_PUBKEY"), "Optional Ed25519 public key PEM path requiring verified signatures on imported offline intel bundles")
	fs.StringVar(&cfg.webDir, "web-dir", "", "Path to built frontend directory (e.g. web/dist)")
	fs.BoolVar(&cfg.seedDemo, "seed-demo", defaultSeed, "Seed sample multi-platform enterprise landscape if DB is empty")
	fs.BoolVar(&cfg.enableGrype, "enable-grype", defaultGrype, "Enable Anchore Grype CVE matching when grype binary is installed")
	fs.DurationVar(&cfg.cveSyncInterval, "cve-sync-interval", envDurationFrom(getenv, "KARON_CVE_SYNC_INTERVAL", 6*time.Hour), "Periodic OSV.dev/Grype/CISA KEV refresh interval (0 to disable)")
	fs.DurationVar(&cfg.eolSyncInterval, "eol-sync-interval", envDurationFrom(getenv, "KARON_EOL_SYNC_INTERVAL", 0), "Optional periodic endoflife.date EOL catalog refresh interval (e.g. 24h; 0 uses embedded offline catalog)")
	fs.DurationVar(&cfg.podTTL, "pod-ttl", envDurationFrom(getenv, "KARON_POD_TTL", defaultPodTTL), "TTL before stale ephemeral kubernetes/docker pods are pruned (0 to disable)")
	fs.DurationVar(&cfg.hostTTL, "host-ttl", envDurationFrom(getenv, "KARON_HOST_TTL", defaultHostTTL), "TTL before stale VMs/bare-metal hosts are pruned (0 to disable)")
	fs.DurationVar(&cfg.snapshotRetention, "snapshot-retention", envDurationFrom(getenv, "KARON_SNAPSHOT_RETENTION", 168*time.Hour), "Retention duration for historical snapshots (always keeps latest per app/host)")
	fs.IntVar(&cfg.vexDraftMinDays, "vex-draft-min-days", envIntFrom(getenv, "KARON_VEX_DRAFT_MIN_DAYS", 7), "Minimum continuous unloaded observation days before proposing an OpenVEX draft")
	fs.IntVar(&cfg.vexDraftMinSnaps, "vex-draft-min-snapshots", envIntFrom(getenv, "KARON_VEX_DRAFT_MIN_SNAPSHOTS", 3), "Minimum consecutive unloaded snapshots before proposing an OpenVEX draft")
	fs.BoolVar(&cfg.enableMaterializedRollups, "enable-materialized-rollups", defaultMaterializedRollups, "Enable materialized fleet/app/topology summary rollup tables for 10,000+ host scale")
	fs.DurationVar(&cfg.otelMetricsTTL, "otel-metrics-ttl", envDurationFrom(getenv, "KARON_OTEL_METRICS_TTL", time.Hour), "Staleness TTL for ingested OpenTelemetry service request-rate metrics (default 1h)")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}

	// If --seed-demo was passed on CLI (not env), disable automatic host/pod pruning unless explicitly overridden
	if cfg.seedDemo && !defaultSeed {
		explicitPodTTL, explicitHostTTL := false, false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "pod-ttl" {
				explicitPodTTL = true
			}
			if f.Name == "host-ttl" {
				explicitHostTTL = true
			}
		})
		if !explicitPodTTL && getenv("KARON_POD_TTL") == "" {
			cfg.podTTL = 0
		}
		if !explicitHostTTL && getenv("KARON_HOST_TTL") == "" {
			cfg.hostTTL = 0
		}
	}

	return cfg, nil
}

// validateServerConfig enforces fail-fast security configuration checks
// so karon-server never silently downgrades to open admin or plaintext HTTP.
func validateServerConfig(cfg *serverConfig) error {
	if (cfg.oidcClientID != "" || cfg.oidcClientSecret != "" || cfg.oidcIssuer != "") && (cfg.oidcClientID == "" || cfg.oidcClientSecret == "") {
		return fmt.Errorf("partial OIDC/Google SSO config detected — both --oidc-client-id and --oidc-client-secret are required")
	}
	if cfg.rbacFile != "" {
		if _, err := server.LoadRBACStrict(cfg.rbacFile); err != nil {
			return fmt.Errorf("invalid --rbac-file %q: %w", cfg.rbacFile, err)
		}
	}
	if cfg.policyFile != "" {
		if _, _, err := server.LoadPolicyRulesStrict(cfg.policyFile); err != nil {
			return fmt.Errorf("invalid --policy-file %q: %w", cfg.policyFile, err)
		}
	}
	if cfg.complianceFile != "" {
		if _, err := server.LoadCompliancePacksStrict(cfg.complianceFile); err != nil {
			return fmt.Errorf("invalid --compliance-file %q: %w", cfg.complianceFile, err)
		}
	}
	if (cfg.tlsCert != "" && cfg.tlsKey == "") || (cfg.tlsKey != "" && cfg.tlsCert == "") {
		return fmt.Errorf("partial TLS config detected — both --tls-cert and --tls-key are required")
	}
	if cfg.tlsClientCA != "" && (cfg.tlsCert == "" || cfg.tlsKey == "") {
		return fmt.Errorf("--tls-client-ca requires both --tls-cert and --tls-key")
	}
	return nil
}

type serverRuntime struct {
	cfg           *serverConfig
	store         *server.Store
	enricher      *server.CVEEnricher
	advisor       *server.RemediationAdvisor
	otlpExporter  *server.OTLPExporter
	tlsSettings   server.ServerTLSConfig
	tlsCfg        *tls.Config
	serviceNowCfg server.ServiceNowConfig
	dxCfg         server.DXConfig
	srv           *server.Server
	httpServer    *http.Server
	eolAPIURL     string
}

func (rt *serverRuntime) Close() {
	if rt.srv != nil {
		_ = rt.srv.Close()
	}
	if rt.store != nil {
		_ = rt.store.Close()
	}
}

func buildServerRuntime(cfg *serverConfig, getenv func(string) string) (*serverRuntime, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if err := validateServerConfig(cfg); err != nil {
		return nil, err
	}

	tlsSettings := server.ServerTLSConfig{
		CertFile:        cfg.tlsCert,
		KeyFile:         cfg.tlsKey,
		ClientCAFile:    cfg.tlsClientCA,
		RequireAgentTLS: cfg.mtlsRequireAgent,
	}
	tlsCfg, err := server.BuildServerTLSConfig(tlsSettings)
	if err != nil {
		return nil, fmt.Errorf("tls config error: %w", err)
	}
	if tlsSettings.RequireAgentTLS && !tlsSettings.MTLSEnabled() {
		return nil, fmt.Errorf("--mtls-require-agent requires --tls-cert, --tls-key, and --tls-client-ca")
	}

	store, err := server.OpenStore(cfg.dbPath)
	if err != nil {
		return nil, err
	}
	store.RollupsEnabled = cfg.enableMaterializedRollups
	if cfg.otelMetricsTTL > 0 {
		store.OTelMetricsTTL = cfg.otelMetricsTTL
	}

	cleanup := true
	defer func() {
		if cleanup {
			_ = store.Close()
		}
	}()

	if cfg.seedDemo {
		ov, err := store.GetOverview(context.Background())
		if err == nil && ov.TotalApps == 0 {
			log.Printf("[karon-server] database is empty; seeding demo enterprise landscape...")
			if err := server.SeedDemoData(context.Background(), store); err != nil {
				log.Printf("[karon-server] demo seed error: %v", err)
			}
		}
	}

	enricher := server.NewCVEEnricher(store)
	enricher.SetGrypeEnabled(cfg.enableGrype)
	if cfg.offline {
		enricher.SetOfflineMode(true)
		log.Printf("[karon-server] strict air-gapped --offline mode enabled (all outbound OSV/KEV/EPSS/EOL fetches disabled)")
	}
	var notifier *server.AlertNotifier
	if cfg.webhookURL != "" {
		notifier = server.NewAlertNotifier(cfg.webhookURL)
		notifier.SetCooldown(cfg.alertCooldown)
		enricher.SetNotifier(notifier)
		log.Printf("[karon-server] real-time KEV, shadow drift, TLS & mTLS webhook alerting enabled (cooldown=%s)", cfg.alertCooldown.String())
	}

	advisor := server.NewRemediationAdvisor(buildLLMConfig(getenv))
	authMgr := server.NewAuthManager(server.GoogleAuthConfig{
		IssuerURL:      cfg.oidcIssuer,
		ProviderName:   cfg.oidcProvider,
		ClientID:       cfg.oidcClientID,
		ClientSecret:   cfg.oidcClientSecret,
		RedirectURL:    cfg.oidcRedirectURL,
		AllowedDomains: parseAllowedDomains(cfg.oidcAllowedDom),
		SessionSecret:  getenv("KARON_SESSION_SECRET"),
		DemoMode:       cfg.seedDemo,
	})

	otlpExporter := server.NewOTLPExporter(cfg.otlpEndpoint, cfg.otlpHeaders)

	serviceNowCfg := server.ServiceNowConfig{
		InstanceURL: getenv("KARON_SERVICENOW_INSTANCE"),
		Username:    getenv("KARON_SERVICENOW_USER"),
		Password:    getenv("KARON_SERVICENOW_PASSWORD"),
	}
	dxCfg := server.DXConfig{
		BaseURL:  getenv("KARON_DX_API_URL"),
		APIToken: getenv("KARON_DX_API_TOKEN"),
	}
	teamsCfg := server.TeamsConfig{
		WebhookURL:     getenv("KARON_TEAMS_WEBHOOK_URL"),
		ConsoleBaseURL: getenv("KARON_CONSOLE_URL"),
	}
	jiraCfg := server.JiraConfig{
		BaseURL:    getenv("KARON_JIRA_URL"),
		Email:      getenv("KARON_JIRA_EMAIL"),
		APIToken:   getenv("KARON_JIRA_TOKEN"),
		ProjectKey: getenv("KARON_JIRA_PROJECT"),
		IssueType:  getenv("KARON_JIRA_ISSUE_TYPE"),
	}
	pagerDutyCfg := server.PagerDutyConfig{
		RoutingKey: getenv("KARON_PAGERDUTY_ROUTING_KEY"),
		EventsURL:  getenv("KARON_PAGERDUTY_EVENTS_URL"),
	}
	gitCfg := server.GitConfig{
		GitHubToken:  getenv("KARON_GITHUB_TOKEN"),
		GitHubAPIURL: getenv("KARON_GITHUB_API_URL"),
		GitLabToken:  getenv("KARON_GITLAB_TOKEN"),
		GitLabAPIURL: getenv("KARON_GITLAB_API_URL"),
	}
	botLLMCfg := server.BotLLMConfig{
		BaseURL:         getenv("KARON_LLM_BASE_URL"),
		Model:           getenv("KARON_LLM_MODEL"),
		APIKey:          getenv("KARON_LLM_API_KEY"),
		Timeout:         envDurationFrom(getenv, "KARON_LLM_TIMEOUT", 15*time.Second),
		AllowPrivateNet: envBoolFrom(getenv, "KARON_LLM_ALLOW_PRIVATE_NET"),
	}
	prBotCfg := server.PRBotConfig{
		AllowedRepos: server.ParseAllowedRepos(getenv("KARON_PR_BOT_ALLOWED_REPOS")),
		MaxOpenPRs:   envIntFrom(getenv, "KARON_PR_BOT_MAX_OPEN_PRS", 3),
		Cooldown:     envDurationFrom(getenv, "KARON_PR_BOT_COOLDOWN", 24*time.Hour),
		AutoTrigger:  envBoolFrom(getenv, "KARON_PR_BOT_AUTO_TRIGGER"),
	}
	socBotCfg := server.SOCBotConfig{
		SlackSigningSecret: getenv("KARON_SLACK_SIGNING_SECRET"),
		SlackBotToken:      getenv("KARON_SLACK_BOT_TOKEN"),
		SlackWebhookURL:    firstEnvFrom(getenv, "KARON_SLACK_WEBHOOK_URL", "KARON_WEBHOOK_URL"),
		TeamsHMACSecret:    getenv("KARON_TEAMS_HMAC_SECRET"),
		ChannelScopes:      server.ParseSOCChannelScopes(getenv("KARON_SOC_BOT_CHANNEL_SCOPES")),
		ConsoleBaseURL:     getenv("KARON_CONSOLE_URL"),
	}
	if cfg.enablePostgresRLS {
		if err := store.EnsurePostgresRLS(context.Background()); err != nil {
			return nil, fmt.Errorf("--enable-postgres-rls: %w", err)
		}
		log.Printf("[karon-server] PostgreSQL Row-Level Security (RLS) tenant isolation policies verified")
	}
	var enrollCA *server.EnrollmentCA
	if cfg.enrollCACert != "" || cfg.enrollCAKey != "" {
		var caErr error
		enrollCA, caErr = server.LoadOrCreateEnrollmentCA(cfg.enrollCACert, cfg.enrollCAKey)
		if caErr != nil {
			return nil, fmt.Errorf("enrollment CA error: %w", caErr)
		}
		log.Printf("[karon-server] 1-click agent mTLS enrollment CA ready (cn=%s)", enrollCA.Cert.Subject.CommonName)
	}

	srv := server.NewServerWithOptions(store, enricher, server.ServerOptions{
		APIKey:           cfg.apiKey,
		ReadAPIKey:       cfg.readAPIKey,
		CORSOrigin:       cfg.corsOrigin,
		WebDir:           cfg.webDir,
		PolicyFile:       cfg.policyFile,
		ComplianceFile:   cfg.complianceFile,
		RBACFile:         cfg.rbacFile,
		WebhookURL:       cfg.webhookURL,
		AuditLogPath:     cfg.auditLog,
		RequireAgentMTLS: tlsSettings.RequireAgentTLS,
		TLSEnabled:       tlsSettings.Enabled(),
		MTLSEnabled:      tlsSettings.MTLSEnabled(),
		OTLPEnabled:      otlpExporter != nil,
		ServiceNow:       serviceNowCfg,
		DX:               dxCfg,
		Teams:            teamsCfg,
		Jira:             jiraCfg,
		PagerDuty:        pagerDutyCfg,
		Advisor:          advisor,
		Auth:             authMgr,
		Notifier:         notifier,
		EnrollmentCA:      enrollCA,
		HubSigningSecret:  cfg.hubSigningSecret,
		SCIMToken:         cfg.scimToken,
		OfflineMode:       cfg.offline,
		IntelSigningKey:   cfg.intelSigningKey,
		IntelVerifyPubKey:    cfg.intelVerifyPubKey,
		Git:                  gitCfg,
		BotLLM:               botLLMCfg,
		PRBot:                prBotCfg,
		SOCBot:               socBotCfg,
		VEXDraftMinDays:            cfg.vexDraftMinDays,
		VEXDraftMinSnapshots:       cfg.vexDraftMinSnaps,
		DisableMaterializedRollups: !cfg.enableMaterializedRollups,
		OTelMetricsTTL:             cfg.otelMetricsTTL,
	})

	httpServer := &http.Server{
		Addr:              cfg.addr,
		Handler:           srv,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	cleanup = false
	return &serverRuntime{
		cfg:           cfg,
		store:         store,
		enricher:      enricher,
		advisor:       advisor,
		otlpExporter:  otlpExporter,
		tlsSettings:   tlsSettings,
		tlsCfg:        tlsCfg,
		serviceNowCfg: serviceNowCfg,
		dxCfg:         dxCfg,
		srv:           srv,
		httpServer:    httpServer,
		eolAPIURL:     getenv("KARON_EOL_API_URL"),
	}, nil
}

func (rt *serverRuntime) startBackgroundJobs(ctx context.Context) {
	cfg := rt.cfg
	// Warm up Anchore Grype vulnerability DB asynchronously on startup (skipped in strict --offline mode)
	if !cfg.offline {
		rt.enricher.WarmupGrypeDB(ctx)
	}

	// Optional periodic endoflife.date lifecycle refresh (disabled in strict --offline mode)
	if !cfg.offline && cfg.eolSyncInterval > 0 {
		log.Printf("[karon-server] periodic endoflife.date EOL catalog refresh enabled (every %s)", cfg.eolSyncInterval.String())
		go func() {
			refresh := func() {
				eCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
				n, err := server.RefreshEOLCatalogFromAPI(eCtx, rt.eolAPIURL, nil, nil)
				cancel()
				if err != nil {
					log.Printf("[karon-server] EOL catalog refresh warning: %v", err)
				} else if n > 0 {
					log.Printf("[karon-server] refreshed %d product lifecycle(s) from endoflife.date", n)
				}
			}
			refresh()
			ticker := time.NewTicker(cfg.eolSyncInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					refresh()
				}
			}
		}()
	}

	// Background periodic CVE + CISA KEV sync (coordinated via PostgreSQL advisory lock in multi-replica HA)
	if cfg.cveSyncInterval > 0 {
		go func() {
			ticker := time.NewTicker(cfg.cveSyncInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					unlock, ok := rt.store.TryAdvisoryLock(ctx, server.LockIDPeriodicCVESync)
					if !ok {
						continue
					}
					syncCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
					n, err := rt.enricher.SyncAll(syncCtx)
					cancel()
					unlock()
					if err != nil {
						log.Printf("[karon-server] periodic CVE sync warning: %v", err)
					} else {
						log.Printf("[karon-server] periodic CVE sync complete: %d vuln links", n)
					}
				}
			}
		}()
	}

	// Background retention janitor (prunes stale ephemeral pods, decommissioned hosts, and expired snapshots)
	if cfg.podTTL > 0 || cfg.hostTTL > 0 || cfg.snapshotRetention > 0 {
		go func() {
			ticker := time.NewTicker(15 * time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					unlock, ok := rt.store.TryAdvisoryLock(ctx, server.LockIDPeriodicPrune)
					if !ok {
						continue
					}
					pruneCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
					res, err := rt.store.PruneStaleData(pruneCtx, cfg.hostTTL, cfg.podTTL, cfg.snapshotRetention)
					cancel()
					unlock()
					if err != nil {
						log.Printf("[karon-server] retention janitor warning: %v", err)
					} else if res.PrunedHosts > 0 || res.PrunedSnapshots > 0 || res.PrunedApps > 0 {
						log.Printf("[karon-server] retention janitor pruned hosts=%d apps=%d snapshots=%d",
							res.PrunedHosts, res.PrunedApps, res.PrunedSnapshots)
					}
				}
			}
		}()
	}

	// Optional scheduled Slack / Teams Executive Digest webhook (e.g. --digest-interval=168h)
	if cfg.digestInterval > 0 && cfg.webhookURL != "" {
		go func() {
			ticker := time.NewTicker(cfg.digestInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					unlock, ok := rt.store.TryAdvisoryLock(ctx, server.LockIDSlackDigest)
					if !ok {
						continue
					}
					dCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
					res, err := rt.store.SendSlackDigest(dCtx, cfg.webhookURL)
					cancel()
					unlock()
					if err != nil {
						log.Printf("[karon-server] scheduled Slack digest warning: %v", err)
					} else {
						log.Printf("[karon-server] scheduled Slack digest delivered: %s", res.DeliveryNote)
					}
				}
			}
		}()
	}

	// Optional scheduled GetDX catalog sync (coordinated via PostgreSQL advisory lock in multi-replica HA)
	if cfg.dxSyncInterval > 0 && rt.dxCfg.APIToken != "" {
		log.Printf("[karon-server] scheduled GetDX catalog sync enabled (every %s, HA advisory lock)", cfg.dxSyncInterval.String())
		go func() {
			ticker := time.NewTicker(cfg.dxSyncInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					sCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
					res, ran, err := rt.store.RunScheduledDXSync(sCtx, rt.dxCfg)
					cancel()
					if !ran {
						continue
					}
					if err != nil {
						log.Printf("[karon-server] scheduled GetDX sync warning: %v", err)
					} else if res != nil {
						log.Printf("[karon-server] scheduled GetDX sync complete: %s", res.SyncNote)
					}
				}
			}
		}()
	}

	// Optional scheduled ServiceNow CMDB/Incident sync (coordinated via PostgreSQL advisory lock in multi-replica HA)
	if cfg.snowSyncInterval > 0 && rt.serviceNowCfg.InstanceURL != "" && rt.serviceNowCfg.Username != "" && rt.serviceNowCfg.Password != "" {
		log.Printf("[karon-server] scheduled ServiceNow CMDB/Incident sync enabled (every %s, HA advisory lock)", cfg.snowSyncInterval.String())
		go func() {
			ticker := time.NewTicker(cfg.snowSyncInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					sCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
					res, ran, err := rt.store.RunScheduledServiceNowSync(sCtx, rt.serviceNowCfg)
					cancel()
					if !ran {
						continue
					}
					if err != nil {
						log.Printf("[karon-server] scheduled ServiceNow sync warning: %v", err)
					} else if res != nil {
						log.Printf("[karon-server] scheduled ServiceNow sync complete: %s", res.SyncNote)
					}
				}
			}
		}()
	}

	// Optional Multi-Enclave Spoke-to-Hub signed delta rollup relay
	if cfg.hubURL != "" && cfg.hubEnclaveID != "" && cfg.hubSyncInterval > 0 {
		hubCfg := server.FederationHubConfig{
			HubURL:        cfg.hubURL,
			EnclaveID:     cfg.hubEnclaveID,
			Region:        cfg.hubRegion,
			APIKey:        cfg.hubAPIKey,
			SigningSecret: cfg.hubSigningSecret,
		}
		log.Printf("[karon-server] multi-enclave spoke relay enabled (enclave=%s -> %s every %s)", hubCfg.EnclaveID, hubCfg.HubURL, cfg.hubSyncInterval.String())
		go func() {
			ticker := time.NewTicker(cfg.hubSyncInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					fCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
					b, err := rt.store.ShipEnclaveRollup(fCtx, hubCfg, nil)
					cancel()
					if err != nil {
						log.Printf("[karon-server] enclave rollup ship warning: %v", err)
					} else if b != nil {
						log.Printf("[karon-server] shipped signed rollup enclave=%s snapshots=%d apps=%d", b.EnclaveID, len(b.Snapshots), b.AppsCount)
					}
				}
			}
		}()
	}

	// Optional OpenTelemetry OTLP/HTTP JSON metrics exporter (Datadog, Dynatrace, New Relic, Grafana Cloud, OTel Collector)
	if rt.otlpExporter != nil && cfg.otlpInterval > 0 {
		log.Printf("[karon-server] OpenTelemetry OTLP metrics export enabled -> %s (every %s)", rt.otlpExporter.Endpoint, cfg.otlpInterval.String())
		go func() {
			ticker := time.NewTicker(cfg.otlpInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					unlock, ok := rt.store.TryAdvisoryLock(ctx, server.LockIDOTLPExport)
					if !ok {
						continue
					}
					oCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
					err := rt.otlpExporter.PushOnce(oCtx, rt.store)
					cancel()
					unlock()
					if err != nil {
						log.Printf("[karon-server] OTLP metrics export warning: %v", err)
					}
				}
			}
		}()
	}
}

// runCLI executes one-shot modes (--version, --backup, --mcp-stdio) or starts the HTTP/HTTPS server until ctx is cancelled.
func runCLI(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout io.Writer) error {
	cfg, err := parseServerConfig(args, getenv)
	if err != nil {
		return err
	}
	if cfg.showVersion {
		_, err := fmt.Fprintf(stdout, "karon-server v%s\n", version.Normalized())
		return err
	}
	if cfg.intelKeygenDir != "" {
		privPath, pubPath, keyID, err := server.GenerateIntelKeypair(cfg.intelKeygenDir)
		if err != nil {
			return fmt.Errorf("--intel-keygen: %w", err)
		}
		_, _ = fmt.Fprintf(stdout, "Generated Ed25519 intel bundle keypair (key_id=%s)\n  private_key: %s\n  public_key:  %s\n", keyID, privPath, pubPath)
		return nil
	}
	if cfg.exportIntelBundle != "" {
		store, err := server.OpenStore(cfg.dbPath)
		if err != nil {
			return err
		}
		defer store.Close()
		eCtx, eCancel := context.WithTimeout(ctx, 2*time.Minute)
		defer eCancel()
		raw, manifest, err := server.ExportIntelBundle(eCtx, store, cfg.intelSigningKey)
		if err != nil {
			return fmt.Errorf("--export-intel-bundle: %w", err)
		}
		if err := os.WriteFile(cfg.exportIntelBundle, raw, 0o600); err != nil {
			return fmt.Errorf("--export-intel-bundle write %s: %w", cfg.exportIntelBundle, err)
		}
		_, _ = fmt.Fprintf(stdout, "Exported intel bundle to %s (sha256=%s, advisories=%d, kevs=%d, epss=%d, eol=%d, signed=%v)\n",
			cfg.exportIntelBundle, manifest.PayloadSHA256, manifest.Counts.OSVAdvisories, manifest.Counts.KEVEntries,
			manifest.Counts.EPSSScores, manifest.Counts.EOLProducts, manifest.SignatureEd25519 != "")
		return nil
	}
	if cfg.importIntelBundle != "" {
		raw, err := os.ReadFile(cfg.importIntelBundle)
		if err != nil {
			return fmt.Errorf("--import-intel-bundle read %s: %w", cfg.importIntelBundle, err)
		}
		store, err := server.OpenStore(cfg.dbPath)
		if err != nil {
			return err
		}
		iCtx, iCancel := context.WithTimeout(ctx, 3*time.Minute)
		rec, ierr := server.ImportIntelBundle(iCtx, store, raw, cfg.intelVerifyPubKey, "cli")
		iCancel()
		_ = store.Close()
		if ierr != nil {
			return fmt.Errorf("--import-intel-bundle: %w", ierr)
		}
		_, _ = fmt.Fprintf(stdout, "Imported intel bundle from %s (sha256=%s, signature_verified=%v, advisories=%d, kevs=%d, epss=%d, eol=%d)\n",
			cfg.importIntelBundle, rec.PayloadSHA256, rec.SignatureVerified, rec.Counts.OSVAdvisories,
			rec.Counts.KEVEntries, rec.Counts.EPSSScores, rec.Counts.EOLProducts)
		if cfg.importIntelOnly || strings.TrimSpace(cfg.addr) == "" {
			return nil
		}
	}
	if cfg.backupPath != "" {
		store, err := server.OpenStore(cfg.dbPath)
		if err != nil {
			return err
		}
		defer store.Close()
		bCtx, bCancel := context.WithTimeout(ctx, 2*time.Minute)
		defer bCancel()
		if err := store.BackupSQLite(bCtx, cfg.backupPath); err != nil {
			return fmt.Errorf("--backup: %w", err)
		}
		log.Printf("[karon-server] consistent SQLite backup written to %s", cfg.backupPath)
		return nil
	}

	rt, err := buildServerRuntime(cfg, getenv)
	if err != nil {
		return err
	}
	defer rt.Close()

	// Optional stdio Model Context Protocol (MCP) mode for local/air-gapped Claude Code & Copilot
	if cfg.mcpStdio {
		if err := server.RunMCPStdio(ctx, rt.srv, stdin, stdout); err != nil && ctx.Err() == nil {
			return fmt.Errorf("--mcp-stdio: %w", err)
		}
		return nil
	}

	rt.startBackgroundJobs(ctx)

	displayURL := formatListenURL(cfg.addr, rt.tlsSettings.Enabled())
	listenErrCh := make(chan error, 1)
	go func() {
		log.Printf("[karon-server] v%s listening on %s (backend=%s, tls=%v, mtls=%v, audit_log=%v, web=%q, grype=%v, ai_llm=%v, read_auth=%v, pod_ttl=%s, host_ttl=%s, snap_retention=%s)",
			version.Normalized(), displayURL, rt.store.Dialect(), rt.tlsSettings.Enabled(), rt.tlsSettings.MTLSEnabled(), cfg.auditLog != "", cfg.webDir, rt.enricher.Status().GrypeAvailable, rt.advisor.Enabled(), cfg.readAPIKey != "",
			cfg.podTTL.String(), cfg.hostTTL.String(), cfg.snapshotRetention.String())
		var err error
		if rt.tlsSettings.Enabled() {
			err = rt.httpServer.ListenAndServeTLS("", "")
		} else {
			err = rt.httpServer.ListenAndServe()
		}
		if err != nil && err != http.ErrServerClosed {
			listenErrCh <- fmt.Errorf("listen error: %w", err)
		}
	}()

	select {
	case err := <-listenErrCh:
		return err
	case <-ctx.Done():
		log.Printf("[karon-server] shutting down...")
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = rt.httpServer.Shutdown(shutCtx)
		return nil
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := runCLI(ctx, os.Args[1:], os.Getenv, os.Stdin, os.Stdout); err != nil {
		log.Fatalf("karon-server: %v", err)
	}
}
