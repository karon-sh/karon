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
	OverviewResponse             = server.OverviewResponse
	AppSummary                   = server.AppSummary
	HostSummary                  = server.HostSummary
	ComplianceReport             = server.ComplianceReport
	ComplianceFrameworkDef       = server.ComplianceFrameworkDef
	ComplianceControlDef         = server.ComplianceControlDef
	ComplianceFrameworksResponse = server.ComplianceFrameworksResponse
	CBOMReport                   = server.CBOMReport
	CBOMSummary                  = server.CBOMSummary
	AIRadarReport                = server.AIRadarReport
	AIRadarSummary               = server.AIRadarSummary
	PolicyRule                   = server.PolicyRule
	PolicyMatch                  = server.PolicyMatch
	PolicyEvaluationReport       = server.PolicyEvaluationReport
	PolicySchemaResponse         = server.PolicySchemaResponse
	IntelBundleManifest          = server.IntelBundleManifest
	IntelBundleCounts            = server.IntelBundleCounts
	IntelBundleImportRecord      = server.IntelBundleImportRecord
	IntelBundleStatusResponse    = server.IntelBundleStatusResponse
	EOLProductExport             = server.EOLProductExport
	EOLCycleExport               = server.EOLCycleExport
	RemediationCampaign          = server.RemediationCampaign
	CampaignTarget               = server.CampaignTarget
	CreateCampaignRequest        = server.CreateCampaignRequest
	UpdateCampaignRequest        = server.UpdateCampaignRequest
	VerifyCampaignResult         = server.VerifyCampaignResult
	GitConfig                    = server.GitConfig
	GitPRResult                  = server.GitPRResult
	SCIMUser                     = server.SCIMUser
	SCIMEmail               = server.SCIMEmail
	SCIMGroup               = server.SCIMGroup
	SCIMGroupMember         = server.SCIMGroupMember
	EnclaveRollupBundle     = server.EnclaveRollupBundle
	EnclaveStatusView       = server.EnclaveStatusView
	BotLLMConfig                 = server.BotLLMConfig
	BotLLMClient                 = server.BotLLMClient
	BotStatusResponse            = server.BotStatusResponse
	PRBotConfig                  = server.PRBotConfig
	RemediationPRRequest         = server.RemediationPRRequest
	RemediationPRResponse        = server.RemediationPRResponse
	SOCBotConfig                 = server.SOCBotConfig
	SOCChannelScope              = server.SOCChannelScope
	StratifiedBlastRadius        = server.StratifiedBlastRadius
	StratifiedTarget             = server.StratifiedTarget
	ProactiveKEVAlertResponse    = server.ProactiveKEVAlertResponse
	VEXDraft                     = server.VEXDraft
	VEXDraftEvidence             = server.VEXDraftEvidence
	VEXDraftListResponse         = server.VEXDraftListResponse
	ComplianceDraftNote          = server.ComplianceDraftNote
	ComplianceDraftNotesResponse = server.ComplianceDraftNotesResponse
	ExecutiveDiffResponse        = server.ExecutiveDiffResponse
	ExecutiveDiffSnapshot        = server.ExecutiveDiffSnapshot
	ExecutiveDiffDeltas          = server.ExecutiveDiffDeltas
	ExecutiveDiffMetric          = server.ExecutiveDiffMetric
	RollupStatusResponse         = server.RollupStatusResponse
	OTelServiceMetric            = server.OTelServiceMetric
	OTelIngestResponse           = server.OTelIngestResponse
	OTelServicesResponse         = server.OTelServicesResponse
	ServiceTopologyResponse      = server.ServiceTopologyResponse
	TopologyNode                 = server.TopologyNode
	TopologyEdge                 = server.TopologyEdge
	AttackPath                   = server.AttackPath
	SARIFLog                     = server.SARIFLog
	SARIFRun                     = server.SARIFRun
	SARIFResult                  = server.SARIFResult
	DependencyTrackConfig        = server.DependencyTrackConfig
	DependencyTrackSyncRequest   = server.DependencyTrackSyncRequest
	DependencyTrackBOMItem       = server.DependencyTrackBOMItem
	DependencyTrackSyncResponse  = server.DependencyTrackSyncResponse
	DefectDojoConfig             = server.DefectDojoConfig
	DefectDojoSyncRequest        = server.DefectDojoSyncRequest
	DefectDojoSyncResponse       = server.DefectDojoSyncResponse
	LinearConfig                 = server.LinearConfig
	LinearSyncRequest            = server.LinearSyncRequest
	LinearIssuePreview           = server.LinearIssuePreview
	LinearSyncResponse           = server.LinearSyncResponse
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

func LoadPolicyRulesStrict(path string) ([]PolicyRule, string, error) {
	return server.LoadPolicyRulesStrict(path)
}

func LoadCompliancePacksStrict(path string) ([]ComplianceFrameworkDef, error) {
	return server.LoadCompliancePacksStrict(path)
}

func GenerateIntelKeypair(dir string) (privPath, pubPath, keyID string, err error) {
	return server.GenerateIntelKeypair(dir)
}

func ExportIntelBundle(ctx context.Context, store *Store, signingPrivKeyPath string) ([]byte, *IntelBundleManifest, error) {
	return server.ExportIntelBundle(ctx, store, signingPrivKeyPath)
}

func ImportIntelBundle(ctx context.Context, store *Store, rawGzipOrJSON []byte, verifyPubKeyPath, actor string) (*IntelBundleImportRecord, error) {
	return server.ImportIntelBundle(ctx, store, rawGzipOrJSON, verifyPubKeyPath, actor)
}

func ExportEOLCatalog() []EOLProductExport {
	return server.ExportEOLCatalog()
}

func ImportEOLCatalog(products []EOLProductExport) int {
	return server.ImportEOLCatalog(products)
}

func NewBotLLMClient(cfg BotLLMConfig) *BotLLMClient {
	return server.NewBotLLMClient(cfg)
}

func ParseAllowedRepos(raw string) []string {
	return server.ParseAllowedRepos(raw)
}

func ParseSOCChannelScopes(raw string) map[string]SOCChannelScope {
	return server.ParseSOCChannelScopes(raw)
}
