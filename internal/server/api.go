package server

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/karon-sh/karon/internal/model"
	"github.com/karon-sh/karon/internal/version"
)

const (
	maxCompressedPayloadBytes   = 32 << 20 // 32 MiB wire payload limit
	maxDecompressedPayloadBytes = 64 << 20 // 64 MiB decompressed limit (prevents gzip bombs)
	maxProcessesPerSnapshot     = 5000     // Anti-DoS bound per host snapshot
	maxComponentsPerSnapshot    = 50000    // Anti-DoS bound per host snapshot
	maxFindingsPerSnapshot      = 5000
	maxTLSCertsPerSnapshot      = 2000
	maxOutboundConnsPerProcess  = 512
	defaultSyncCooldown         = 15 * time.Second
)

func validateSnapshotBounds(snap *model.Snapshot) error {
	if len(snap.Processes) > maxProcessesPerSnapshot {
		return fmt.Errorf("snapshot exceeds maximum process limit (%d)", maxProcessesPerSnapshot)
	}
	for _, p := range snap.Processes {
		if len(p.OutboundConns) > maxOutboundConnsPerProcess {
			return fmt.Errorf("process %s exceeds maximum outbound connection limit (%d)", p.Name, maxOutboundConnsPerProcess)
		}
	}
	if len(snap.SBOM.Components) > maxComponentsPerSnapshot {
		return fmt.Errorf("snapshot exceeds maximum SBOM component limit (%d)", maxComponentsPerSnapshot)
	}
	if len(snap.SecurityFindings) > maxFindingsPerSnapshot {
		return fmt.Errorf("snapshot exceeds maximum security findings limit (%d)", maxFindingsPerSnapshot)
	}
	if len(snap.TLSCerts) > maxTLSCertsPerSnapshot {
		return fmt.Errorf("snapshot exceeds maximum TLS certificate limit (%d)", maxTLSCertsPerSnapshot)
	}
	return nil
}

func sanitizeDownloadFilename(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else if r == ':' || r == '/' || r == ' ' {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-.")
	if out == "" {
		return "karon-export"
	}
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}

// IngestAuthenticator validates agent ingestion, CI policy gate, and mTLS cert rotation requests
// in a multi-tenant SaaS control plane (e.g. per-tenant API keys or tenant-bound mTLS client certs).
type IngestAuthenticator func(r *http.Request) (tenantID string, actor string, ok bool, errMsg string)

// ReadAuthenticator validates console and read API requests in a multi-tenant SaaS control plane
// (e.g. cloud workspace session cookies or scoped read API keys).
type ReadAuthenticator func(r *http.Request) (tenantID string, user *SessionUser, access *AccessContext, ok bool, errMsg string)

// QuotaChecker optionally enforces per-tenant workload/host plan limits before ingesting a snapshot.
// Returning a non-nil error rejects ingestion with HTTP 402 Payment Required.
type QuotaChecker func(ctx context.Context, tenantID string, snap *model.Snapshot) error

// EnrollmentCAResolver optionally resolves an isolated per-tenant Intermediate CA for mTLS agent enrollment
// and certificate rotation inside a multi-tenant control plane (Phase 1.4).
type EnrollmentCAResolver func(ctx context.Context, tenantID string) (*EnrollmentCA, error)

type cloudAuthUserCtxKey struct{}
type cloudAccessCtxKey struct{}

// ServerOptions configures HTTP security, CORS, static UI serving, AI advisor, Google SSO, policy rules, RBAC, mTLS, SIEM audit logging, and operational integrations.
type ServerOptions struct {
	APIKey               string               // Optional Bearer token required for agent ingestion (POST /api/v1/snapshots)
	ReadAPIKey           string               // Optional Bearer token required for read APIs, /metrics, and manual CVE sync
	CORSOrigin           string               // Allowed Access-Control-Allow-Origin (empty disables CORS headers)
	WebDir               string               // Optional directory containing built frontend SPA assets
	PolicyFile           string               // Optional YAML file overriding built-in runtime governance policy rules
	ComplianceFile       string               // Optional YAML file defining custom compliance frameworks & controls
	RBACFile             string               // Optional YAML file defining Google SSO RBAC roles & team scopes
	WebhookURL           string               // Optional Slack / MS Teams webhook URL for alerts & executive digests
	ServiceNow           ServiceNowConfig     // Optional live ServiceNow REST credentials (zero creds required for preview)
	DX                   DXConfig             // Optional live DX (getdx.com) Web API credentials for catalog upsert
	Teams                TeamsConfig           // Optional Microsoft Teams Adaptive Card webhook configuration
	Jira                 JiraConfig            // Optional Jira remediation epic/issue sync configuration
	PagerDuty            PagerDutyConfig       // Optional PagerDuty Events API v2 KEV escalation configuration
	DependencyTrack      DependencyTrackConfig // Optional OWASP Dependency-Track CycloneDX BOM upload configuration
	DefectDojo           DefectDojoConfig      // Optional OWASP DefectDojo SARIF import configuration
	AuditLogPath         string               // Optional append-only SHA-256 hash-chained JSONL SIEM audit log file path
	RequireAgentMTLS     bool                 // Require a verified mTLS client certificate on agent ingest & CI gate endpoints
	TLSEnabled           bool                 // True when karon-server is serving HTTPS
	MTLSEnabled          bool                 // True when karon-server has a client CA pool configured for mTLS
	OTLPEnabled          bool                 // True when OpenTelemetry OTLP metrics export is active
	SyncCooldown         time.Duration        // Minimum interval between manual /vulnerabilities/sync triggers (0 = 15s default, <0 = disabled)
	Advisor              *RemediationAdvisor  // Optional remediation & AI modernization advisor
	Auth                 *AuthManager         // Optional OAuth2/OIDC SSO manager (Google, Entra ID, Okta, Keycloak)
	Notifier             *AlertNotifier       // Optional shared webhook notifier for KEV, shadow drift, TLS & mTLS expiry alerts
	TenantResolver       TenantResolver       // Optional multi-tenant request resolver hook for commercial/SaaS control planes (defaults to "default")
	IngestAuthenticator  IngestAuthenticator  // Optional multi-tenant agent ingest / CI gate authenticator hook
	ReadAuthenticator    ReadAuthenticator    // Optional multi-tenant console / read API authenticator hook
	QuotaChecker         QuotaChecker         // Optional per-tenant plan quota check executed before snapshot ingestion
	EnrollmentCA         *EnrollmentCA        // Optional internal CA for 1-click agent enrollment tokens & zero-restart mTLS cert rotation
	EnrollmentCAResolver EnrollmentCAResolver // Optional per-tenant isolated CA resolver for multi-tenant SaaS control planes
	HubSigningSecret     string               // Optional HMAC-SHA256 signing secret verifying multi-enclave federation rollups
	SCIMToken            string               // Optional Bearer token enabling SCIM 2.0 /scim/v2/Users & /Groups dynamic RBAC sync
	OfflineMode          bool                 // Strict air-gap mode disabling all outbound OSV/KEV/EPSS/EOL/Grype downloads
	IntelSigningKey      string               // Optional Ed25519 private key PEM path for signing exported offline intel bundles
	IntelVerifyPubKey    string               // Optional Ed25519 public key PEM path requiring verified signatures on imported intel bundles
	Git                  GitConfig            // Optional GitHub/GitLab API tokens for live remediation PR/Issue creation & merge checks
	BotLLM               BotLLMConfig         // Optional opt-in BYO-LLM / local Ollama config (disabled by default)
	PRBot                PRBotConfig          // Guardrails for Workflow A (Autonomous Remediation PR Bot)
	SOCBot               SOCBotConfig         // Config for Workflow B (Interactive Slack & MS Teams SOC Responder Bot)
	VEXDraftMinDays            int           // Minimum continuous unloaded observation window in days before drafting OpenVEX (default 7)
	VEXDraftMinSnapshots       int           // Minimum consecutive unloaded snapshots before drafting OpenVEX (default 3)
	DisableMaterializedRollups bool          // Opt-out flag to disable materialized rollup caching (rollups enabled by default)
	OTelMetricsTTL             time.Duration // Optional staleness TTL for ingested OpenTelemetry service metrics (default 1h)
}

// Server wires HTTP routes to Store and CVEEnricher.
type Server struct {
	store             *Store
	enricher          *CVEEnricher
	advisor           *RemediationAdvisor
	auth              *AuthManager
	notifier          *AlertNotifier
	rbac              *RBACEngine
	audit             *AuditLogger
	policyRules           []PolicyRule
	policySource          string
	customCompliancePacks []ComplianceFrameworkDef
	webhookURL        string
	serviceNow        ServiceNowConfig
	dx                DXConfig
	teams             TeamsConfig
	jira              JiraConfig
	pagerDuty         PagerDutyConfig
	dependencyTrack   DependencyTrackConfig
	defectDojo        DefectDojoConfig
	tenantResolver    TenantResolver
	ingestAuth        IngestAuthenticator
	readAuth          ReadAuthenticator
	quotaChecker      QuotaChecker
	enrollCA          *EnrollmentCA
	enrollCAResolver  EnrollmentCAResolver
	hubSigningSecret      string
	scimToken             string
	offlineMode           bool
	intelSigningKey       string
	intelVerifyPubKey     string
	gitConfig             GitConfig
	botLLM                *BotLLMClient
	prBotCfg              PRBotConfig
	socBotCfg             SOCBotConfig
	vexDraftMinDays       int
	vexDraftMinSnapshots  int
	apiKey            string
	readAPIKey        string
	corsOrigin        string
	webDir            string
	absWebDir         string
	requireAgentMTLS  bool
	tlsEnabled        bool
	mtlsEnabled       bool
	otlpEnabled       bool
	maxDecompBytes    int64
	syncCooldown      time.Duration
	syncMu            sync.Mutex
	lastManualSync    time.Time
	queryLimiter      *ipRateLimiter
	authLimiter       *ipRateLimiter
	ingestSem         chan struct{}
	ingestedSnapshots atomic.Int64
	mux               *http.ServeMux
}

// NewServer constructs a Server using basic options (kept for backward compatibility).
func NewServer(store *Store, enricher *CVEEnricher, apiKey, webDir string) *Server {
	return NewServerWithOptions(store, enricher, ServerOptions{
		APIKey: apiKey,
		WebDir: webDir,
	})
}

// NewServerWithOptions constructs a production-hardened Server with explicit auth, CORS, mTLS, audit logging, and rate-limit policies.
func NewServerWithOptions(store *Store, enricher *CVEEnricher, opts ServerOptions) *Server {
	cooldown := opts.SyncCooldown
	if cooldown == 0 {
		cooldown = defaultSyncCooldown
	}
	advisor := opts.Advisor
	if advisor == nil {
		advisor = NewRemediationAdvisor(LLMConfig{})
	}
	authMgr := opts.Auth
	if authMgr == nil {
		authMgr = NewAuthManager(GoogleAuthConfig{})
	}
	absWeb := ""
	if opts.WebDir != "" {
		if resolved, err := filepath.Abs(opts.WebDir); err == nil {
			absWeb = resolved
		}
	}
	policyRules, policySource := LoadPolicyRules(opts.PolicyFile)
	customCompliancePacks := LoadCompliancePacks(opts.ComplianceFile)
	rbacEngine := LoadRBAC(opts.RBACFile)
	auditLog, err := NewAuditLogger(opts.AuditLogPath)
	if err != nil {
		log.Printf("[karon-server] audit log file init warning (%s): %v — falling back to in-memory ring buffer", opts.AuditLogPath, err)
		auditLog, _ = NewAuditLogger("")
	}
	notifier := opts.Notifier
	if notifier == nil && strings.TrimSpace(opts.WebhookURL) != "" {
		notifier = NewAlertNotifier(opts.WebhookURL)
	}
	if opts.OfflineMode && enricher != nil {
		enricher.SetOfflineMode(true)
	}
	if store != nil {
		if opts.DisableMaterializedRollups {
			store.RollupsEnabled = false
		}
		if opts.OTelMetricsTTL > 0 {
			store.OTelMetricsTTL = opts.OTelMetricsTTL
		}
	}
	botLLM := NewBotLLMClient(opts.BotLLM)
	prBotCfg := opts.PRBot
	if prBotCfg.MaxOpenPRs <= 0 {
		prBotCfg.MaxOpenPRs = defaultPRBotMaxOpenPRs
	}
	if prBotCfg.Cooldown <= 0 {
		prBotCfg.Cooldown = defaultPRBotCooldown
	}
	socBotCfg := opts.SOCBot
	if socBotCfg.ConsoleBaseURL == "" {
		socBotCfg.ConsoleBaseURL = opts.Teams.ConsoleBaseURL
	}
	vexMinDays := opts.VEXDraftMinDays
	if vexMinDays <= 0 {
		vexMinDays = defaultVEXDraftMinDays
	}
	vexMinSnaps := opts.VEXDraftMinSnapshots
	if vexMinSnaps <= 0 {
		vexMinSnaps = defaultVEXDraftMinSnapshots
	}
	s := &Server{
		store:            store,
		enricher:         enricher,
		advisor:          advisor,
		auth:             authMgr,
		notifier:         notifier,
		rbac:             rbacEngine,
		audit:            auditLog,
		policyRules:           policyRules,
		policySource:          policySource,
		customCompliancePacks: customCompliancePacks,
		webhookURL:       strings.TrimSpace(opts.WebhookURL),
		serviceNow:       opts.ServiceNow,
		dx:               opts.DX,
		teams:            opts.Teams,
		jira:             opts.Jira,
		pagerDuty:        opts.PagerDuty,
		dependencyTrack:  opts.DependencyTrack,
		defectDojo:       opts.DefectDojo,
		tenantResolver:   opts.TenantResolver,
		ingestAuth:       opts.IngestAuthenticator,
		readAuth:         opts.ReadAuthenticator,
		quotaChecker:     opts.QuotaChecker,
		enrollCA:         opts.EnrollmentCA,
		enrollCAResolver: opts.EnrollmentCAResolver,
		hubSigningSecret:      strings.TrimSpace(opts.HubSigningSecret),
		scimToken:             strings.TrimSpace(opts.SCIMToken),
		offlineMode:           opts.OfflineMode,
		intelSigningKey:       strings.TrimSpace(opts.IntelSigningKey),
		intelVerifyPubKey:     strings.TrimSpace(opts.IntelVerifyPubKey),
		gitConfig:             opts.Git,
		botLLM:                botLLM,
		prBotCfg:              prBotCfg,
		socBotCfg:             socBotCfg,
		vexDraftMinDays:       vexMinDays,
		vexDraftMinSnapshots:  vexMinSnaps,
		apiKey:           opts.APIKey,
		readAPIKey:       opts.ReadAPIKey,
		corsOrigin:       strings.TrimSpace(opts.CORSOrigin),
		webDir:           opts.WebDir,
		absWebDir:        absWeb,
		requireAgentMTLS: opts.RequireAgentMTLS,
		tlsEnabled:       opts.TLSEnabled,
		mtlsEnabled:      opts.MTLSEnabled,
		otlpEnabled:      opts.OTLPEnabled,
		maxDecompBytes:   maxDecompressedPayloadBytes,
		syncCooldown:     cooldown,
		queryLimiter:     newIPRateLimiter(20, 60),
		authLimiter:      newIPRateLimiter(5, 20),
		ingestSem:        make(chan struct{}, maxConcurrentIngests),
		mux:              http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) effectiveMaxDecompBytes() int64 {
	if s.maxDecompBytes > 0 {
		return s.maxDecompBytes
	}
	return maxDecompressedPayloadBytes
}

// Close releases optional server resources such as the append-only SIEM audit log handle.
func (s *Server) Close() error {
	if s.audit != nil {
		return s.audit.Close()
	}
	return nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Baseline HTTP security headers
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
	if isSecureRequest(r) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}

	// Explicit opt-in CORS (no implicit wildcard * in production)
	if s.corsOrigin != "" {
		w.Header().Set("Access-Control-Allow-Origin", s.corsOrigin)
		if s.corsOrigin != "*" {
			w.Header().Add("Vary", "Origin")
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, Content-Encoding, X-Karon-Demo-Role")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
	} else if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// Defense-in-depth CSRF Origin / Sec-Fetch-Site verification for browser cookie-authenticated mutations
	if err := verifyMutationCSRF(r, s.corsOrigin); err != nil {
		s.audit.Record(AuditEvent{
			Action:   "auth.csrf_blocked",
			Actor:    s.requestActor(r),
			SourceIP: requestSourceIP(r),
			Target:   r.Method + " " + r.URL.Path,
			Status:   "denied",
			Details:  map[string]any{"reason": err.Error()},
		})
		writeError(w, http.StatusForbidden, err.Error())
		return
	}

	// Multi-tenant context propagation (defaults to "default" in single-tenant OSS; pluggable for Karon Cloud)
	if s.tenantResolver != nil {
		r = r.WithContext(WithTenant(r.Context(), s.tenantResolver(r)))
	}

	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	// Health & auth status endpoints remain open for probes and SPA login discovery
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/v1/auth/me", s.handleAuthMe)
	s.mux.HandleFunc("GET /auth/google/login", s.withRateLimit(s.authLimiter, s.auth.HandleGoogleLogin))
	s.mux.HandleFunc("GET /auth/google/callback", s.withRateLimit(s.authLimiter, s.auth.HandleGoogleCallback))
	s.mux.HandleFunc("GET /auth/oidc/login", s.withRateLimit(s.authLimiter, s.auth.HandleGoogleLogin))
	s.mux.HandleFunc("GET /auth/oidc/callback", s.withRateLimit(s.authLimiter, s.auth.HandleGoogleCallback))
	s.mux.HandleFunc("POST /auth/logout", s.auth.HandleLogout)

	// Agent ingestion (protected by APIKey when configured)
	s.mux.HandleFunc("POST /api/v1/snapshots", s.handleIngestSnapshot)

	// Prometheus metrics & read/query APIs (protected by OIDC SSO session or ReadAPIKey when configured)
	s.mux.HandleFunc("GET /api/v1/agents", s.withReadAuth(s.handleListAgents))
	s.mux.HandleFunc("GET /metrics", s.withRateLimit(s.queryLimiter, s.withReadAuth(s.handleMetrics)))
	s.mux.HandleFunc("GET /api/v1/overview", s.withReadAuth(s.handleOverview))
	s.mux.HandleFunc("GET /api/v1/apps", s.withReadAuth(s.handleListApps))
	s.mux.HandleFunc("GET /api/v1/apps/{id}", s.withReadAuth(s.handleGetApp))
	s.mux.HandleFunc("GET /api/v1/apps/{id}/sbom", s.withReadAuth(s.handleGetAppSBOM))
	s.mux.HandleFunc("GET /api/v1/apps/{id}/sbom-diff", s.withReadAuth(s.handleGetAppSBOMDiff))
	s.mux.HandleFunc("GET /api/v1/sarif", s.withReadAuth(s.handleGetSARIF))
	s.mux.HandleFunc("GET /api/v1/apps/{id}/sarif", s.withReadAuth(s.handleGetAppSARIF))
	s.mux.HandleFunc("GET /api/v1/apps/{id}/remediation", s.withReadAuth(s.handleGetAppRemediation))
	s.mux.HandleFunc("GET /api/v1/remediation/impact", s.withReadAuth(s.handleRemediationImpact))
	s.mux.HandleFunc("POST /api/v1/remediation/pr", s.withReadAuth(s.handleCreateRemediationPR))
	s.mux.HandleFunc("GET /api/v1/bots/status", s.withReadAuth(s.handleBotStatus))
	s.mux.HandleFunc("POST /api/v1/bots/slack/events", s.withRateLimit(s.queryLimiter, s.handleSlackEvents))
	s.mux.HandleFunc("POST /api/v1/bots/slack/commands", s.withRateLimit(s.queryLimiter, s.handleSlackCommands))
	s.mux.HandleFunc("POST /api/v1/bots/slack/interactions", s.withRateLimit(s.queryLimiter, s.handleSlackInteractions))
	s.mux.HandleFunc("POST /api/v1/bots/teams/events", s.withRateLimit(s.queryLimiter, s.handleTeamsEvents))
	s.mux.HandleFunc("POST /api/v1/bots/slack/test-alert", s.withReadAuth(s.handleSlackTestAlert))
	s.mux.HandleFunc("GET /api/v1/apps/{id}/backstage", s.withReadAuth(s.handleGetAppBackstage))
	s.mux.HandleFunc("GET /api/v1/apps/{id}/renovate", s.withReadAuth(s.handleGetAppRenovate))
	s.mux.HandleFunc("GET /api/v1/apps/{id}/ai-prompts", s.withReadAuth(s.handleGetAppAIPrompts))
	s.mux.HandleFunc("GET /api/v1/renovate-preset.json", s.withReadAuth(s.handleOrgRenovatePreset))
	s.mux.HandleFunc("POST /api/v1/mcp", s.withRateLimit(s.queryLimiter, s.withReadAuth(s.handleMCP)))
	s.mux.HandleFunc("GET /api/v1/audit", s.withReadAuth(s.handleListAudit))
	s.mux.HandleFunc("GET /api/v1/search", s.withRateLimit(s.queryLimiter, s.withReadAuth(s.handleGlobalSearch)))
	s.mux.HandleFunc("GET /api/v1/licenses", s.withReadAuth(s.handleListLicenses))
	s.mux.HandleFunc("GET /api/v1/scorecards", s.withReadAuth(s.handleScorecards))
	s.mux.HandleFunc("GET /api/v1/policies/evaluate", s.withReadAuth(s.handleEvaluatePolicies))
	s.mux.HandleFunc("GET /api/v1/policies/schema", s.withReadAuth(s.handlePolicySchema))
	s.mux.HandleFunc("POST /api/v1/policies/evaluate-snapshot", s.withRateLimit(s.queryLimiter, s.handleEvaluateCandidateSnapshot))
	s.mux.HandleFunc("GET /api/v1/cbom", s.withReadAuth(s.handleGetCBOM))
	s.mux.HandleFunc("GET /api/v1/cbom/export", s.withReadAuth(s.handleExportCBOM))
	s.mux.HandleFunc("GET /api/v1/ai-radar", s.withReadAuth(s.handleGetAIRadar))
	s.mux.HandleFunc("GET /api/v1/topology", s.withReadAuth(s.handleTopology))
	s.mux.HandleFunc("GET /api/v1/posture", s.withReadAuth(s.handlePosture))
	s.mux.HandleFunc("GET /api/v1/vex", s.withReadAuth(s.handleListVEX))
	s.mux.HandleFunc("POST /api/v1/vex", s.withReadAuth(s.handleUpsertVEX))
	s.mux.HandleFunc("DELETE /api/v1/vex/{id}", s.withReadAuth(s.handleDeleteVEX))
	s.mux.HandleFunc("GET /api/v1/vex/drafts", s.withReadAuth(s.handleListVEXDrafts))
	s.mux.HandleFunc("POST /api/v1/vex/drafts", s.withReadAuth(s.handleCreateVEXDraft))
	s.mux.HandleFunc("POST /api/v1/vex/drafts/generate", s.withReadAuth(s.handleGenerateVEXDrafts))
	s.mux.HandleFunc("POST /api/v1/vex/drafts/{id}/approve", s.withReadAuth(s.handleApproveVEXDraft))
	s.mux.HandleFunc("POST /api/v1/vex/drafts/{id}/reject", s.withReadAuth(s.handleRejectVEXDraft))
	s.mux.HandleFunc("GET /api/v1/briefing", s.withReadAuth(s.handleBriefing))
	s.mux.HandleFunc("GET /api/v1/briefing/diff", s.withReadAuth(s.handleBriefingDiff))
	s.mux.HandleFunc("GET /api/v1/integrations/slack/digest", s.withReadAuth(s.handleSlackDigest))
	s.mux.HandleFunc("POST /api/v1/integrations/slack/digest", s.withReadAuth(s.handleSendSlackDigest))
	s.mux.HandleFunc("GET /api/v1/integrations/servicenow/preview", s.withReadAuth(s.handleServiceNowPreview))
	s.mux.HandleFunc("POST /api/v1/integrations/servicenow/sync", s.withReadAuth(s.handleServiceNowSync))
	s.mux.HandleFunc("POST /api/v1/integrations/dx/sync", s.withReadAuth(s.handleDXSync))
	s.mux.HandleFunc("GET /api/v1/integrations/teams/digest", s.withReadAuth(s.handleTeamsDigest))
	s.mux.HandleFunc("POST /api/v1/integrations/teams/digest", s.withReadAuth(s.handleSendTeamsDigest))
	s.mux.HandleFunc("GET /api/v1/integrations/jira/preview", s.withReadAuth(s.handleJiraPreview))
	s.mux.HandleFunc("POST /api/v1/integrations/jira/sync", s.withReadAuth(s.handleJiraSync))
	s.mux.HandleFunc("GET /api/v1/integrations/pagerduty/preview", s.withReadAuth(s.handlePagerDutyPreview))
	s.mux.HandleFunc("POST /api/v1/integrations/pagerduty/trigger", s.withReadAuth(s.handlePagerDutyTrigger))
	s.mux.HandleFunc("POST /api/v1/integrations/dependency-track/sync", s.withReadAuth(s.handleDependencyTrackSync))
	s.mux.HandleFunc("POST /api/v1/integrations/defectdojo/sync", s.withReadAuth(s.handleDefectDojoSync))

	// 1-Click Agent Enrollment & Automated mTLS Rotation
	s.mux.HandleFunc("POST /api/v1/enrollment/tokens", s.withReadAuth(s.handleCreateEnrollmentToken))
	s.mux.HandleFunc("POST /api/v1/enrollment/enroll", s.withRateLimit(s.authLimiter, s.handleAgentEnroll))
	s.mux.HandleFunc("POST /api/v1/enrollment/rotate", s.withRateLimit(s.authLimiter, s.handleAgentCertRotate))

	// Multi-Enclave Hub-and-Spoke Federation
	s.mux.HandleFunc("POST /api/v1/federation/rollup", s.handleFederationRollupIngest)
	s.mux.HandleFunc("GET /api/v1/federation/enclaves", s.withReadAuth(s.handleListFederationEnclaves))

	// Enterprise SCIM 2.0 Provisioning & Dynamic Group-to-RBAC Sync
	s.mux.HandleFunc("GET /scim/v2/Users", s.withSCIMAuth(s.handleSCIMListUsers))
	s.mux.HandleFunc("POST /scim/v2/Users", s.withSCIMAuth(s.handleSCIMCreateUser))
	s.mux.HandleFunc("GET /scim/v2/Users/{id}", s.withSCIMAuth(s.handleSCIMGetUser))
	s.mux.HandleFunc("PUT /scim/v2/Users/{id}", s.withSCIMAuth(s.handleSCIMUpdateUser))
	s.mux.HandleFunc("PATCH /scim/v2/Users/{id}", s.withSCIMAuth(s.handleSCIMPatchUser))
	s.mux.HandleFunc("DELETE /scim/v2/Users/{id}", s.withSCIMAuth(s.handleSCIMDeleteUser))
	s.mux.HandleFunc("GET /scim/v2/Groups", s.withSCIMAuth(s.handleSCIMListGroups))
	s.mux.HandleFunc("POST /scim/v2/Groups", s.withSCIMAuth(s.handleSCIMCreateGroup))
	s.mux.HandleFunc("PUT /scim/v2/Groups/{id}", s.withSCIMAuth(s.handleSCIMUpdateGroup))
	s.mux.HandleFunc("DELETE /scim/v2/Groups/{id}", s.withSCIMAuth(s.handleSCIMDeleteGroup))

	s.mux.HandleFunc("GET /api/v1/runtimes", s.withReadAuth(s.handleListRuntimes))
	s.mux.HandleFunc("GET /api/v1/legacy", s.withReadAuth(s.handleListLegacyRadar))
	s.mux.HandleFunc("GET /api/v1/changes", s.withReadAuth(s.handleListChanges))
	s.mux.HandleFunc("GET /api/v1/certificates", s.withReadAuth(s.handleListCertificates))
	s.mux.HandleFunc("GET /api/v1/compliance", s.withReadAuth(s.handleCompliance))
	s.mux.HandleFunc("GET /api/v1/compliance/frameworks", s.withReadAuth(s.handleListComplianceFrameworks))
	s.mux.HandleFunc("GET /api/v1/compliance/draft-notes", s.withReadAuth(s.handleComplianceDraftNotes))
	s.mux.HandleFunc("GET /api/v1/export/inventory.csv", s.withReadAuth(s.handleExportInventoryCSV))
	s.mux.HandleFunc("GET /api/v1/hosts", s.withReadAuth(s.handleListHosts))
	s.mux.HandleFunc("GET /api/v1/components", s.withReadAuth(s.handleListComponents))
	s.mux.HandleFunc("GET /api/v1/vulnerabilities", s.withReadAuth(s.handleListVulnerabilities))
	s.mux.HandleFunc("GET /api/v1/vulnerabilities/status", s.withReadAuth(s.handleSyncStatus))
	s.mux.HandleFunc("GET /api/v1/sync/status", s.withReadAuth(s.handleSyncStatus))
	s.mux.HandleFunc("POST /api/v1/vulnerabilities/sync", s.withReadAuth(s.handleSyncVulnerabilities))

	// Signed Air-Gapped Offline Intel Bundles (Admin-only)
	s.mux.HandleFunc("GET /api/v1/admin/intel-bundle/status", s.withReadAuth(s.handleIntelBundleStatus))
	s.mux.HandleFunc("POST /api/v1/admin/intel-bundle/import", s.withReadAuth(s.handleIntelBundleImport))
	s.mux.HandleFunc("GET /api/v1/admin/intel-bundle/export", s.withReadAuth(s.handleIntelBundleExport))

	// Materialized Fleet Rollups (Admin-only)
	s.mux.HandleFunc("GET /api/v1/admin/rollups/status", s.withReadAuth(s.handleAdminRollupsStatus))
	s.mux.HandleFunc("POST /api/v1/admin/rollups/refresh", s.withReadAuth(s.handleAdminRollupsRefresh))

	// OpenTelemetry Service & Request-Rate Correlation
	s.mux.HandleFunc("POST /api/v1/otel/metrics", s.withRateLimit(s.queryLimiter, s.handleIngestOTelMetrics))
	s.mux.HandleFunc("GET /api/v1/otel/services", s.withReadAuth(s.handleListOTelServices))

	// Closed-Loop Remediation Campaigns & Hybrid Git PRs
	s.mux.HandleFunc("GET /api/v1/campaigns", s.withReadAuth(s.handleListCampaigns))
	s.mux.HandleFunc("POST /api/v1/campaigns", s.withReadAuth(s.handleCreateCampaign))
	s.mux.HandleFunc("GET /api/v1/campaigns/{id}", s.withReadAuth(s.handleGetCampaign))
	s.mux.HandleFunc("PATCH /api/v1/campaigns/{id}", s.withReadAuth(s.handleUpdateCampaign))
	s.mux.HandleFunc("DELETE /api/v1/campaigns/{id}", s.withReadAuth(s.handleDeleteCampaign))
	s.mux.HandleFunc("POST /api/v1/campaigns/{id}/verify", s.withReadAuth(s.handleVerifyCampaign))
	s.mux.HandleFunc("POST /api/v1/campaigns/{id}/targets/{targetId}/pr", s.withReadAuth(s.handleOpenCampaignTargetPR))

	// Static SPA web UI fallback
	s.mux.HandleFunc("/", s.handleSPA)
}

func validBearerToken(authHeader, expected string) bool {
	if expected == "" {
		return true
	}
	const prefix = "Bearer "
	if !strings.HasPrefix(authHeader, prefix) {
		return false
	}
	provided := authHeader[len(prefix):]
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func (s *Server) withReadAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Multi-tenant SaaS control plane read authenticator hook takes precedence when configured.
		if s.readAuth != nil {
			tid, user, acc, ok, errMsg := s.readAuth(r)
			if !ok {
				writeError(w, http.StatusUnauthorized, firstNonEmpty(errMsg, "workspace authentication required"))
				return
			}
			ctx := WithTenant(r.Context(), tid)
			if user != nil {
				ctx = context.WithValue(ctx, cloudAuthUserCtxKey{}, user)
			}
			if acc != nil {
				ctx = context.WithValue(ctx, cloudAccessCtxKey{}, *acc)
			}
			next(w, r.WithContext(ctx))
			return
		}
		// Allow programmatic callers with valid ReadAPIKey (e.g. Prometheus scraper or CI)
		if s.readAPIKey != "" && validBearerToken(r.Header.Get("Authorization"), s.readAPIKey) {
			next(w, r)
			return
		}
		// If Google/OIDC SSO is enabled, require a verified signed session cookie & enforce instant SCIM deprovisioning
		if s.auth.Enabled() {
			if user := s.auth.CurrentUser(r); user != nil {
				if _, _, revoked := s.store.ResolveSCIMAccess(r.Context(), user.Email); revoked {
					writeError(w, http.StatusForbidden, "account deprovisioned via SCIM")
					return
				}
				next(w, r)
				return
			}
			writeError(w, http.StatusUnauthorized, "google sso authentication required")
			return
		}
		// Otherwise enforce ReadAPIKey if configured (demo mode when both are empty)
		if s.readAPIKey != "" {
			writeError(w, http.StatusUnauthorized, "invalid read api key")
			return
		}
		next(w, r)
	}
}

func (s *Server) withRateLimit(lim *ipRateLimiter, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if lim != nil && !lim.Allow(requestSourceIP(r)) {
			w.Header().Set("Retry-After", "2")
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded; retry shortly")
			return
		}
		next(w, r)
	}
}

func (s *Server) accessContext(r *http.Request) AccessContext {
	if r != nil {
		if acc, ok := r.Context().Value(cloudAccessCtxKey{}).(AccessContext); ok {
			return acc
		}
	}
	// Programmatic ReadAPIKey bearer tokens (e.g. Prometheus scraper, MCP client, SIEM audit pull)
	// receive read-only security_auditor access (never admin writes!) when no SSO user cookie is present.
	if s.readAPIKey != "" && s.auth.CurrentUser(r) == nil && validBearerToken(r.Header.Get("Authorization"), s.readAPIKey) {
		return AccessContext{
			Role:        "security_auditor",
			CanAdmin:    false,
			CanWriteVEX: false,
			RBACEnabled: true,
		}
	}
	user := s.auth.CurrentUser(r)
	if s.auth.Enabled() && user != nil {
		if scimAcc, found, revoked := s.store.ResolveSCIMAccess(r.Context(), user.Email); revoked || found {
			return scimAcc
		}
	}
	return s.rbac.Resolve(r, user, s.auth.Enabled())
}

func (s *Server) loadScopedAppDetail(w http.ResponseWriter, r *http.Request, forbiddenMsg string) (string, *AppDetailResponse, bool) {
	rawID := r.PathValue("id")
	appID, err := url.PathUnescape(rawID)
	if err != nil {
		appID = rawID
	}
	detail, err := s.store.GetAppDetail(r.Context(), appID)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "application not found")
		return "", nil, false
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return "", nil, false
	}
	if !s.accessContext(r).CanAccessTeam(detail.App.Team) {
		writeError(w, http.StatusForbidden, forbiddenMsg)
		return "", nil, false
	}
	return appID, detail, true
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	if s.readAuth != nil {
		tid, user, acc, ok, _ := s.readAuth(r)
		st := AuthStatus{
			SSOEnabled:    true,
			Provider:      "karon-cloud",
			DemoMode:      false,
			Authenticated: ok,
			User:          user,
			LoginURL:      "/cloud",
		}
		if ok {
			st.TenantID = NormalizeTenantID(tid)
			if acc != nil {
				st.Role = acc.Role
				st.AllowedTeams = acc.AllowedTeams
				st.CanAdmin = acc.CanAdmin
				st.CanWriteVEX = acc.CanWriteVEX
				st.RBACEnabled = acc.RBACEnabled
			}
		}
		writeJSON(w, http.StatusOK, st)
		return
	}
	st := s.auth.Status(r)
	acc := s.accessContext(r)
	st.Role = acc.Role
	st.AllowedTeams = acc.AllowedTeams
	st.CanAdmin = acc.CanAdmin
	st.CanWriteVEX = acc.CanWriteVEX
	st.RBACEnabled = acc.RBACEnabled
	st.IsDemoOverride = acc.IsDemoOverride
	if tid := TenantFromContext(r.Context()); tid != DefaultTenantID {
		st.TenantID = tid
	}
	// Only expose distinct team names in open / demo preview mode (never when SSO or ReadAPIKey auth is active).
	if !s.auth.Enabled() && s.readAPIKey == "" {
		st.AvailableTeams = s.store.ListDistinctTeams(r.Context())
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) requireAdminRole(w http.ResponseWriter, r *http.Request, action string) (AccessContext, bool) {
	acc := s.accessContext(r)
	if !acc.CanAdmin {
		s.audit.Record(AuditEvent{
			Action:   "auth.denied",
			Actor:    s.requestActor(r),
			Role:     acc.Role,
			SourceIP: requestSourceIP(r),
			Target:   action,
			Status:   "denied",
		})
		writeError(w, http.StatusForbidden, "current RBAC role ("+acc.Role+") cannot execute "+action+"; admin role required")
		return acc, false
	}
	return acc, true
}

func (s *Server) requestActor(r *http.Request) string {
	if cn, ok := verifiedClientCertIdentity(r); ok {
		return "mtls:" + cn
	}
	if r != nil {
		if cu, ok := r.Context().Value(cloudAuthUserCtxKey{}).(*SessionUser); ok && cu != nil && cu.Email != "" {
			return cu.Email
		}
	}
	if u := s.auth.CurrentUser(r); u != nil && u.Email != "" {
		return u.Email
	}
	if r != nil && strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		return "api-token"
	}
	return "demo-user"
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":             "ok",
		"version":            version.Normalized(),
		"db_backend":         s.store.Dialect(),
		"schema_version":     s.store.SchemaVersion(r.Context()),
		"ha_locks_enabled":   s.store.Dialect() == string(dialectPostgres),
		"sso_enabled":        s.auth.Enabled(),
		"oidc_provider":      s.auth.Provider(),
		"ai_remediation_llm": s.advisor.Enabled(),
		"tls_enabled":        s.tlsEnabled,
		"mtls_enabled":       s.mtlsEnabled,
		"otlp_enabled":       s.otlpEnabled,
		"audit_log_file":     s.audit.FileEnabled(),
		"mcp_enabled":        true,
		"offline_mode":       s.offlineMode || s.enricher.OfflineMode(),
		"time":               time.Now().UTC().Format(time.RFC3339),
		"cve":                s.enricher.Status(),
	})
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if s.webDir == "" || s.absWebDir == "" {
		writeJSON(w, http.StatusOK, map[string]string{
			"service": "karon-server",
			"message": "API is running. Start the web UI dev server or pass --web-dir=web/dist.",
		})
		return
	}

	// Reject explicit path traversal segments before joining with absWebDir
	rawPath := r.URL.Path
	for _, seg := range strings.Split(rawPath, "/") {
		if seg == ".." {
			writeError(w, http.StatusBadRequest, "invalid path")
			return
		}
	}

	cleaned := filepath.Clean(strings.TrimPrefix(rawPath, "/"))
	target := filepath.Join(s.absWebDir, cleaned)
	absTarget, err := filepath.Abs(target)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid path")
		return
	}
	rel, err := filepath.Rel(s.absWebDir, absTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		writeError(w, http.StatusBadRequest, "invalid path")
		return
	}

	if info, err := os.Stat(absTarget); err == nil && !info.IsDir() {
		if strings.HasPrefix(rel, "assets"+string(filepath.Separator)) {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else if rel == "index.html" {
			w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		}
		http.ServeFile(w, r, absTarget)
		return
	}

	indexPath := filepath.Join(s.absWebDir, "index.html")
	if _, err := os.Stat(indexPath); err == nil {
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		http.ServeFile(w, r, indexPath)
		return
	}
	http.NotFound(w, r)
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
