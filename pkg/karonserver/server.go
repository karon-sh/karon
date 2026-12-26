// Package karonserver exposes Karon's embeddable multi-tenant inventory store,
// CVE enrichment engine, enrollment CA, and HTTP server as a stable Go library
// so external SaaS control planes (e.g. github.com/karon-sh/karon-cloud) can import
// the Apache-2.0 engine directly with zero OSS forks.
package karonserver

import (
	"context"
	"net/http"

	"github.com/karon-sh/karon/internal/server"
	"github.com/karon-sh/karon/pkg/karonmodel"
)

const (
	DefaultTenantID       = server.DefaultTenantID
	LockIDPeriodicCVESync = server.LockIDPeriodicCVESync
)

type (
	Store                   = server.Store
	Server                  = server.Server
	ServerOptions           = server.ServerOptions
	CVEEnricher             = server.CVEEnricher
	RemediationAdvisor      = server.RemediationAdvisor
	LLMConfig               = server.LLMConfig
	AuthManager             = server.AuthManager
	GoogleAuthConfig        = server.GoogleAuthConfig
	SessionUser             = server.SessionUser
	AuthStatus              = server.AuthStatus
	AccessContext           = server.AccessContext
	AlertNotifier           = server.AlertNotifier
	EnrollmentCA            = server.EnrollmentCA
	EnrollmentCAResolver    = server.EnrollmentCAResolver
	EnrollmentTokenRequest  = server.EnrollmentTokenRequest
	EnrollmentTokenResponse = server.EnrollmentTokenResponse
	TenantResolver          = server.TenantResolver
	IngestAuthenticator     = server.IngestAuthenticator
	ReadAuthenticator       = server.ReadAuthenticator
	QuotaChecker            = server.QuotaChecker
	TenantUsageSummary      = server.TenantUsageSummary
	TenantMeteringSnapshot  = server.TenantMeteringSnapshot
	DistinctQueryComponent  = server.DistinctQueryComponent
	SharedIntelCacheSummary = server.SharedIntelCacheSummary
	PruneResult             = server.PruneResult
	OverviewResponse        = server.OverviewResponse
	AppSummary              = server.AppSummary
	HostSummary             = server.HostSummary
	ComplianceReport        = server.ComplianceReport
	SCIMUser                = server.SCIMUser
	SCIMEmail               = server.SCIMEmail
	SCIMGroup               = server.SCIMGroup
	SCIMGroupMember         = server.SCIMGroupMember
	EnclaveRollupBundle     = server.EnclaveRollupBundle
	EnclaveStatusView       = server.EnclaveStatusView
)

func OpenStore(dbPathOrDSN string) (*Store, error) {
	return server.OpenStore(dbPathOrDSN)
}

func NewCVEEnricher(store *Store) *CVEEnricher {
	return server.NewCVEEnricher(store)
}

func NewRemediationAdvisor(cfg LLMConfig) *RemediationAdvisor {
	return server.NewRemediationAdvisor(cfg)
}

func NewAuthManager(cfg GoogleAuthConfig) *AuthManager {
	return server.NewAuthManager(cfg)
}

func NewAlertNotifier(webhookURL string) *AlertNotifier {
	return server.NewAlertNotifier(webhookURL)
}

func NewServerWithOptions(store *Store, enricher *CVEEnricher, opts ServerOptions) *Server {
	return server.NewServerWithOptions(store, enricher, opts)
}

func LoadOrCreateEnrollmentCA(certPath, keyPath string) (*EnrollmentCA, error) {
	return server.LoadOrCreateEnrollmentCA(certPath, keyPath)
}

func GenerateSelfSignedEnrollmentCA(commonName string) (*EnrollmentCA, []byte, error) {
	return server.GenerateSelfSignedEnrollmentCA(commonName)
}

func WithTenant(ctx context.Context, tenantID string) context.Context {
	return server.WithTenant(ctx, tenantID)
}

func TenantFromContext(ctx context.Context) string {
	return server.TenantFromContext(ctx)
}

func NormalizeTenantID(raw string) string {
	return server.NormalizeTenantID(raw)
}

func VerifiedClientCertTenant(r *http.Request) (string, bool) {
	return server.VerifiedClientCertTenant(r)
}

func SnapshotHostID(snap *karonmodel.Snapshot) string {
	return server.SnapshotHostID(snap)
}

func GeneratePostgresRLSDDL() []string {
	return server.GeneratePostgresRLSDDL()
}

func RefreshEOLCatalogFromAPI(ctx context.Context, baseURL string, products []string, client *http.Client) (int, error) {
	return server.RefreshEOLCatalogFromAPI(ctx, baseURL, products, client)
}

func SignRollupHMAC(secret string, payload []byte) string {
	return server.SignRollupHMAC(secret, payload)
}

func VerifyRollupHMAC(secret, sigHeader string, payload []byte) bool {
	return server.VerifyRollupHMAC(secret, sigHeader, payload)
}
