package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ComplianceControl captures one auditable technical control evaluated directly from live SQL inventory.
type ComplianceControl struct {
	ID           string   `json:"id"`
	Article      string   `json:"article"`
	Title        string   `json:"title"`
	Status       string   `json:"status"` // PASS, WARN, FAIL
	Metric       string   `json:"metric"`
	Details      string   `json:"details"`
	AffectedApps []string `json:"affected_apps"`
}

// ComplianceReport is a tamper-evident audit evidence pack for built-in and custom YAML compliance frameworks.
type ComplianceReport struct {
	Framework      string              `json:"framework"`
	Title          string              `json:"title"`
	Source         string              `json:"source,omitempty"` // builtin or custom
	GeneratedAt    string              `json:"generated_at"`
	ScorePercent   int                 `json:"score_percent"`
	PassedControls int                 `json:"passed_controls"`
	WarnControls   int                 `json:"warn_controls"`
	FailedControls int                 `json:"failed_controls"`
	TotalControls  int                 `json:"total_controls"`
	SHA256Digest   string              `json:"sha256_digest"`
	Controls       []ComplianceControl `json:"controls"`
	MarkdownReport string              `json:"markdown_report"`
}

// ComplianceControlDef defines a single control in a declarative YAML compliance pack.
type ComplianceControlDef struct {
	ID            string       `yaml:"id" json:"id"`
	Article       string       `yaml:"article" json:"article"`
	Title         string       `yaml:"title" json:"title"`
	Description   string       `yaml:"description,omitempty" json:"description,omitempty"`
	MetricCheck   string       `yaml:"metric_check,omitempty" json:"metric_check,omitempty"`
	Match         *PolicyMatch `yaml:"match,omitempty" json:"match,omitempty"`
	WarnThreshold int          `yaml:"warn_threshold,omitempty" json:"warn_threshold,omitempty"`
	FailThreshold int          `yaml:"fail_threshold,omitempty" json:"fail_threshold,omitempty"`
}

// ComplianceFrameworkDef defines a custom compliance pack loaded from YAML (--compliance-file).
type ComplianceFrameworkDef struct {
	ID          string                 `yaml:"id" json:"id"`
	Title       string                 `yaml:"title" json:"title"`
	Description string                 `yaml:"description,omitempty" json:"description,omitempty"`
	Source      string                 `yaml:"-" json:"source"` // builtin or custom
	Controls    []ComplianceControlDef `yaml:"controls" json:"controls"`
}

// ComplianceFrameworkSummary describes an available compliance framework returned by GET /api/v1/compliance/frameworks.
type ComplianceFrameworkSummary struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	Source       string `json:"source"` // builtin or custom
	Description  string `json:"description"`
	ControlCount int    `json:"control_count"`
}

// ComplianceFrameworksResponse powers GET /api/v1/compliance/frameworks.
type ComplianceFrameworksResponse struct {
	Frameworks  []ComplianceFrameworkSummary `json:"frameworks"`
	StarterYAML string                       `json:"starter_yaml,omitempty"`
}

// validComplianceMetricChecks enumerates supported built-in metric check IDs for custom YAML controls.
var validComplianceMetricChecks = map[string]bool{
	"inventory_freshness": true,
	"sbom_coverage":       true,
	"kev_zero":            true,
	"critical_cves":       true,
	"eol_zero":            true,
	"shadow_ownership":    true,
	"tls_hygiene":         true,
	"weak_crypto_zero":    true,
	"posture_hardening":   true,
	"provenance_coverage": true,
	"ai_inventory":        true,
	"mcp_hardening":       true,
	"shadow_ai_zero":      true,
	"ai_data_flow_zero":        true,
	"unsafe_model_zero":        true,
	"eo14412_dsa_zero":         true,
	"eo14412_dh_zero":          true,
	"eo14412_ec_pairing_zero":  true,
	"eo14412_accelerated_ecc":  true,
	"eo14412_pqc_transition":   true,
}

// ComplianceStarterYAML returns a copyable custom compliance pack YAML template.
func ComplianceStarterYAML() string {
	return `# Karon Custom Compliance Pack (pass via --compliance-file or KARON_COMPLIANCE_FILE)
frameworks:
  - id: internal-security-baseline
    title: Internal Production Security & AI Governance Baseline
    description: Custom organizational control pack combining live SBOM, crypto hygiene, and declarative predicates.
    controls:
      - id: BASE-01
        article: Sec. 1.1
        title: Zero Actively Exploited CISA KEV Vulnerabilities
        metric_check: kev_zero

      - id: BASE-02
        article: Sec. 2.1
        title: Production Java Workloads Must Run Java 17+
        description: All production JVM workloads must run on Java 17 LTS or newer.
        fail_threshold: 1
        match:
          environment: prod
          runtime: java
          runtime_version_lt: "17"

      - id: BASE-03
        article: Sec. 3.1
        title: Zero Weak Classical Cryptography (RSA < 2048, SHA-1, TLS 1.0/1.1)
        metric_check: weak_crypto_zero

      - id: BASE-04
        article: Sec. 4.1
        title: No Exposed Tier-1 Workloads Shipping Unapproved SaaS LLM SDKs
        description: Tier-1 internet/network-exposed services must not bundle SaaS LLM SDKs without review.
        warn_threshold: 1
        fail_threshold: 2
        match:
          environment: prod
          criticality: tier-1
          exposure_in: ["internet", "network"]
          ai_sdk_detected: true
`
}

// BuiltinComplianceFrameworks returns summary metadata for all built-in compliance packs.
func BuiltinComplianceFrameworks() []ComplianceFrameworkSummary {
	return []ComplianceFrameworkSummary{
		{
			ID:           "dora",
			Title:        "EU DORA — Digital Operational Resilience Act (ICT Risk & Legacy Governance)",
			Source:       "builtin",
			Description:  "Continuous ICT asset identification, shadow IT mapping, EOL risk governance, CycloneDX SBOMs, CISA KEVs, and TLS hygiene.",
			ControlCount: 6,
		},
		{
			ID:           "pci-dss",
			Title:        "PCI-DSS v4.0 — Software Inventory, SBOM & Vulnerability Controls",
			Source:       "builtin",
			Description:  "System component inventory (Req. 2.4), SBOM tracking (Req. 6.3.2), CISA KEV/Critical CVE SLAs (Req. 6.3.3), EOL (Req. 6.2), and TLS (Req. 4.2.1).",
			ControlCount: 6,
		},
		{
			ID:           "iso27001",
			Title:        "ISO/IEC 27001:2022 — Asset Inventory & Technical Vulnerability Management",
			Source:       "builtin",
			Description:  "Live ICT asset inventory & ownership (A.5.9), SBOM/KEV/EOL vulnerability lifecycle (A.8.8), and cryptographic key hygiene (A.8.24).",
			ControlCount: 6,
		},
		{
			ID:           "nis2",
			Title:        "EU NIS2 Directive — Supply-Chain Security & Vulnerability Handling",
			Source:       "builtin",
			Description:  "ICT risk visibility, supply-chain SBOM tracking, rapid KEV handling, legacy elimination, cyber hygiene, and encryption controls (Art. 21).",
			ControlCount: 6,
		},
		{
			ID:           "soc2",
			Title:        "SOC 2 Type II — Trust Services Criteria (Security & Availability)",
			Source:       "builtin",
			Description:  "CC6.1 logical access & runtime hardening, CC6.6 encryption/TLS & crypto hygiene, CC7.1 vulnerability & KEV management, CC8.1 change/provenance governance, A1.2 EOL & availability.",
			ControlCount: 5,
		},
		{
			ID:           "fca-pra",
			Title:        "UK FCA / PRA Operational Resilience (PS21/3 & SS1/21)",
			Source:       "builtin",
			Description:  "Important Business Service mapping & ownership, third-party supply-chain SBOM transparency, legacy/EOL obsolescence, cyber resilience/KEV exposure, and cryptographic continuity.",
			ControlCount: 5,
		},
		{
			ID:           "eu-ai-act",
			Title:        "EU AI Act (Regulation (EU) 2024/1689) — AI Inventory, Security & Governance",
			Source:       "builtin",
			Description:  "Art. 11/53 AI system & ML-BOM inventory, Art. 15 AI cybersecurity & exposed MCP/inference controls, Shadow AI SDK governance, Tier-1 data-to-AI protection, and unsafe pickle model prevention.",
			ControlCount: 5,
		},
		{
			ID:           "usg-pqc-eo14412",
			Title:        "USG PQC / EO 14412 (Dec 2026) - Federal Post-Quantum Cryptography Triage",
			Source:       "builtin",
			Description:  "Dec 30, 2026 USG Joint Statement under EO 14412: zero DSA, zero deprecated DH groups (IKE 22/23/24, MODP <2048, weak SSH/TLS DH), zero EC pairing libs, accelerated P-256/Ed25519 migration, and NIST exposure-first PQC readiness.",
			ControlCount: 5,
		},
	}
}

// ListComplianceFrameworks returns all built-in + custom YAML compliance packs and starter template.
func ListComplianceFrameworks(customPacks []ComplianceFrameworkDef) ComplianceFrameworksResponse {
	items := BuiltinComplianceFrameworks()
	for _, p := range customPacks {
		items = append(items, ComplianceFrameworkSummary{
			ID:           strings.ToLower(strings.TrimSpace(p.ID)),
			Title:        p.Title,
			Source:       "custom",
			Description:  p.Description,
			ControlCount: len(p.Controls),
		})
	}
	return ComplianceFrameworksResponse{
		Frameworks:  items,
		StarterYAML: ComplianceStarterYAML(),
	}
}

// LoadCompliancePacksStrict parses and validates custom YAML compliance frameworks, failing fast on invalid YAML or schema errors.
func LoadCompliancePacksStrict(path string) ([]ComplianceFrameworkDef, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, nil
	}
	data, err := os.ReadFile(trimmed)
	if err != nil {
		return nil, err
	}

	var multi struct {
		Frameworks []ComplianceFrameworkDef `yaml:"frameworks"`
	}
	if err := yaml.Unmarshal(data, &multi); err != nil {
		return nil, fmt.Errorf("parse compliance YAML: %w", err)
	}

	packs := multi.Frameworks
	if len(packs) == 0 {
		// Allow single-framework top-level YAML format
		var single ComplianceFrameworkDef
		if err := yaml.Unmarshal(data, &single); err != nil {
			return nil, fmt.Errorf("parse single compliance framework YAML: %w", err)
		}
		if strings.TrimSpace(single.ID) != "" || len(single.Controls) > 0 {
			packs = []ComplianceFrameworkDef{single}
		}
	}
	if len(packs) == 0 {
		return nil, fmt.Errorf("compliance file %s contains zero frameworks", trimmed)
	}

	seenIDs := map[string]bool{}
	for i := range packs {
		packs[i].ID = strings.ToLower(strings.TrimSpace(packs[i].ID))
		packs[i].Title = strings.TrimSpace(packs[i].Title)
		packs[i].Source = "custom"
		if packs[i].ID == "" {
			return nil, fmt.Errorf("compliance framework at index %d missing required id", i)
		}
		if seenIDs[packs[i].ID] {
			return nil, fmt.Errorf("duplicate compliance framework id %q", packs[i].ID)
		}
		seenIDs[packs[i].ID] = true
		if packs[i].Title == "" {
			return nil, fmt.Errorf("compliance framework %q missing required title", packs[i].ID)
		}
		if len(packs[i].Controls) == 0 {
			return nil, fmt.Errorf("compliance framework %q contains zero controls", packs[i].ID)
		}
		for j, c := range packs[i].Controls {
			if strings.TrimSpace(c.ID) == "" || strings.TrimSpace(c.Title) == "" {
				return nil, fmt.Errorf("compliance framework %q control %d requires both id and title", packs[i].ID, j)
			}
			mc := strings.ToLower(strings.TrimSpace(c.MetricCheck))
			if mc == "" && c.Match == nil {
				return nil, fmt.Errorf("compliance framework %q control %q must define either metric_check or match", packs[i].ID, c.ID)
			}
			if mc != "" && !validComplianceMetricChecks[mc] {
				return nil, fmt.Errorf("compliance framework %q control %q uses unknown metric_check %q", packs[i].ID, c.ID, c.MetricCheck)
			}
			packs[i].Controls[j].MetricCheck = mc
		}
	}
	return packs, nil
}

// LoadCompliancePacks loads custom YAML compliance packs, returning nil on error.
func LoadCompliancePacks(path string) []ComplianceFrameworkDef {
	packs, err := LoadCompliancePacksStrict(path)
	if err != nil {
		return nil
	}
	return packs
}

// complianceExtraContext carries optional extended telemetry (processes, posture, CBOM, AI Radar)
// for SOC 2, UK FCA/PRA, EU AI Act, and custom declarative YAML compliance packs.
type complianceExtraContext struct {
	procs   []ProcessView
	posture *PostureSummaryResponse
	cbom    *CBOMReport
	aiRadar *AIRadarReport
	dataset *policyEvalDataset
}

// EvaluateCompliance evaluates concrete technical controls against live Karon inventory for the requested framework.
func (s *Store) EvaluateCompliance(ctx context.Context, framework string) (*ComplianceReport, error) {
	return s.EvaluateComplianceWithPacksForAccess(ctx, framework, nil, AccessContext{})
}

type complianceInventory struct {
	ov    *OverviewResponse
	apps  []AppSummary
	hosts []HostSummary
	vulns []VulnerabilitySummary
	certs []TLSCertView
	procs []ProcessView
}

// EvaluateComplianceWithPacksForAccess evaluates built-in OR custom YAML compliance packs strictly scoped to acc.
func (s *Store) EvaluateComplianceWithPacksForAccess(ctx context.Context, framework string, customPacks []ComplianceFrameworkDef, acc AccessContext) (*ComplianceReport, error) {
	fw := strings.ToLower(strings.TrimSpace(framework))
	if fw == "" {
		fw = "dora"
	}
	matchedCustom := findCustomCompliancePack(customPacks, fw)

	inv, err := s.loadComplianceInventory(ctx, acc)
	if err != nil {
		return nil, err
	}
	extra := s.loadComplianceExtraContext(ctx, fw, matchedCustom, inv.procs, acc)

	if matchedCustom != nil {
		return evaluateCustomCompliancePack(*matchedCustom, inv.ov, inv.apps, inv.hosts, inv.vulns, inv.certs, extra), nil
	}
	return evaluateComplianceFromDataWithExtra(fw, inv.ov, inv.apps, inv.hosts, inv.vulns, inv.certs, extra), nil
}

func findCustomCompliancePack(packs []ComplianceFrameworkDef, fw string) *ComplianceFrameworkDef {
	for i := range packs {
		if strings.EqualFold(packs[i].ID, fw) {
			return &packs[i]
		}
	}
	return nil
}

func (s *Store) loadComplianceInventory(ctx context.Context, acc AccessContext) (*complianceInventory, error) {
	ov, err := s.GetOverviewForAccess(ctx, acc)
	if err != nil {
		return nil, err
	}
	inv := &complianceInventory{ov: ov}
	if !acc.IsTeamScoped() {
		if inv.apps, err = s.ListApps(ctx, "", "", ""); err != nil {
			return nil, err
		}
		if inv.hosts, err = s.ListHosts(ctx, ""); err != nil {
			return nil, err
		}
		if inv.vulns, err = s.ListVulnerabilities(ctx, "", "", ""); err != nil {
			return nil, err
		}
		if inv.certs, err = s.ListTLSCerts(ctx, ""); err != nil {
			return nil, err
		}
		inv.procs, _ = s.queryProcesses(ctx, "")
		return inv, nil
	}
	scope, err := s.resolveScopeSets(ctx, acc)
	if err != nil {
		return nil, err
	}
	inv.apps, inv.procs = scope.apps, scope.processes
	if inv.hosts, err = s.loadScopedHosts(ctx, acc); err != nil {
		return nil, err
	}
	allVulns, err := s.ListVulnerabilities(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	inv.vulns = FilterVulnerabilitiesForAccess(allVulns, acc)
	if inv.certs, err = s.loadScopedCerts(ctx, acc); err != nil {
		return nil, err
	}
	return inv, nil
}

func (s *Store) loadScopedHosts(ctx context.Context, acc AccessContext) ([]HostSummary, error) {
	allHosts, err := s.ListHosts(ctx, "")
	if err != nil {
		return nil, err
	}
	return s.FilterHostsForAccess(ctx, allHosts, acc)
}

func (s *Store) loadScopedCerts(ctx context.Context, acc AccessContext) ([]TLSCertView, error) {
	allCerts, err := s.ListTLSCerts(ctx, "")
	if err != nil {
		return nil, err
	}
	return s.FilterCertificatesForAccess(ctx, allCerts, acc)
}

func complianceNeedsExtendedTelemetry(fw string, matchedCustom *ComplianceFrameworkDef) bool {
	if matchedCustom != nil {
		return true
	}
	switch fw {
	case "soc2", "soc-2", "fca-pra", "fca", "pra", "ps21-3", "eu-ai-act", "ai-act", "eu_ai_act", "usg-pqc-eo14412", "eo14412", "eo-14412", "usg-pqc":
		return true
	default:
		return false
	}
}

func (s *Store) loadComplianceExtraContext(ctx context.Context, fw string, matchedCustom *ComplianceFrameworkDef, procs []ProcessView, acc AccessContext) *complianceExtraContext {
	if !complianceNeedsExtendedTelemetry(fw, matchedCustom) {
		return nil
	}
	extra := &complianceExtraContext{procs: procs}
	posture, _ := s.GetPostureSummary(ctx, "", "")
	if posture != nil && acc.IsTeamScoped() {
		posture = filterPostureForAccess(posture, acc)
	}
	extra.posture = posture
	extra.cbom, _ = s.GetCBOMReport(ctx, acc)
	extra.aiRadar, _ = s.GetAIRadar(ctx, acc)
	if matchedCustom != nil {
		extra.dataset, _ = s.loadPolicyEvalDataset(ctx, acc, "", customPackNeedsComponents(*matchedCustom))
	}
	return extra
}

func filterPostureForAccess(posture *PostureSummaryResponse, acc AccessContext) *PostureSummaryResponse {
	filtered := &PostureSummaryResponse{
		SeverityCounts: map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
		CheckCounts:    map[string]int{},
		Findings:       []SecurityFindingView{},
	}
	for _, f := range posture.Findings {
		if !acc.CanAccessTeam(f.Team) {
			continue
		}
		filtered.Findings = append(filtered.Findings, f)
		filtered.SeverityCounts[strings.ToUpper(f.Severity)]++
		filtered.CheckCounts[f.CheckID]++
	}
	filtered.TotalFindings = len(filtered.Findings)
	return filtered
}

func customPackNeedsComponents(pack ComplianceFrameworkDef) bool {
	for _, ctrl := range pack.Controls {
		if ctrl.Match != nil && (ctrl.Match.ComponentMatch != "" || len(ctrl.Match.LicenseIn) > 0 || ctrl.Match.RequireLoaded) {
			return true
		}
	}
	return false
}

// evaluateComplianceFromData preserves the pure deterministic signature used by compliance oracle tests.
func evaluateComplianceFromData(fw string, ov *OverviewResponse, apps []AppSummary, hosts []HostSummary, vulns []VulnerabilitySummary, certs []TLSCertView) *ComplianceReport {
	return evaluateComplianceFromDataWithExtra(fw, ov, apps, hosts, vulns, certs, nil)
}

type complianceMetricEvaluators struct {
	inventoryFreshness func(id, art, title string) ComplianceControl
	sbomCoverage       func(id, art, title string) ComplianceControl
	kevZero            func(id, art, title string) ComplianceControl
	critCVE            func(id, art, title string) ComplianceControl
	eolZero            func(id, art, title string) ComplianceControl
	shadowOwnership    func(id, art, title string) ComplianceControl
	tlsHygiene         func(id, art, title string) ComplianceControl
	weakCryptoZero     func(id, art, title string) ComplianceControl
	postureHardening   func(id, art, title string) ComplianceControl
	provenanceCoverage func(id, art, title string) ComplianceControl
	aiInventory        func(id, art, title string) ComplianceControl
	mcpHardening       func(id, art, title string) ComplianceControl
	shadowAIZero       func(id, art, title string) ComplianceControl
	aiDataFlowZero        func(id, art, title string) ComplianceControl
	unsafeModelZero       func(id, art, title string) ComplianceControl
	eo14412DSAZero        func(id, art, title string) ComplianceControl
	eo14412DHZero         func(id, art, title string) ComplianceControl
	eo14412ECPairingZero  func(id, art, title string) ComplianceControl
	eo14412AcceleratedECC func(id, art, title string) ComplianceControl
	eo14412PQCTransition  func(id, art, title string) ComplianceControl
}

type complianceEvalData struct {
	ov             *OverviewResponse
	apps           []AppSummary
	hosts          []HostSummary
	certs          []TLSCertView
	extra          *complianceExtraContext
	freshHosts     int
	staleHostNames []string
	noSBOMApps     []string
	unownedApps    []string
	shadowApps     []string
	eolApps        []string
	critApps       []string
	kevApps        []string
	activeKEVCount int
	expiredCerts   []string
	soonCerts      []string
	weakCerts      []string
}

func makeComplianceControl(id, art, title, status, metric, details string, affected []string) ComplianceControl {
	if affected == nil {
		affected = []string{}
	}
	return ComplianceControl{
		ID: id, Article: art, Title: title, Status: status,
		Metric: metric, Details: details, AffectedApps: affected,
	}
}

func buildComplianceEvaluators(ov *OverviewResponse, apps []AppSummary, hosts []HostSummary, vulns []VulnerabilitySummary, certs []TLSCertView, extra *complianceExtraContext, now time.Time) complianceMetricEvaluators {
	if ov == nil {
		ov = &OverviewResponse{}
	}
	if extra == nil {
		extra = &complianceExtraContext{}
	}
	d := &complianceEvalData{ov: ov, apps: apps, hosts: hosts, certs: certs, extra: extra}
	d.populateHostFreshness(now)
	d.populateAppBuckets()
	d.populateKEVBuckets(vulns)
	d.populateCertBuckets()

	return complianceMetricEvaluators{
		inventoryFreshness: d.evalInventoryFreshness,
		sbomCoverage:       d.evalSBOMCoverage,
		kevZero:            d.evalKEVZero,
		critCVE:            d.evalCritCVE,
		eolZero:            d.evalEOLZero,
		shadowOwnership:    d.evalShadowOwnership,
		tlsHygiene:         d.evalTLSHygiene,
		weakCryptoZero:     d.evalWeakCryptoZero,
		postureHardening:   d.evalPostureHardening,
		provenanceCoverage: d.evalProvenanceCoverage,
		aiInventory:        d.evalAIInventory,
		mcpHardening:       d.evalMCPHardening,
		shadowAIZero:       d.evalShadowAIZero,
		aiDataFlowZero:        d.evalAIDataFlowZero,
		unsafeModelZero:       d.evalUnsafeModelZero,
		eo14412DSAZero:        d.evalEO14412DSAZero,
		eo14412DHZero:         d.evalEO14412DHZero,
		eo14412ECPairingZero:  d.evalEO14412ECPairingZero,
		eo14412AcceleratedECC: d.evalEO14412AcceleratedECC,
		eo14412PQCTransition:  d.evalEO14412PQCTransition,
	}
}

func (d *complianceEvalData) populateHostFreshness(now time.Time) {
	for _, h := range d.hosts {
		if t, err := time.Parse(time.RFC3339, h.LastSeenAt); err == nil && now.Sub(t) <= 24*time.Hour {
			d.freshHosts++
		} else {
			d.staleHostNames = append(d.staleHostNames, h.Hostname)
		}
	}
}

func (d *complianceEvalData) populateAppBuckets() {
	for _, a := range d.apps {
		if a.ComponentCount == 0 {
			d.noSBOMApps = append(d.noSBOMApps, a.Name)
		}
		if isUnownedApp(a) {
			d.unownedApps = append(d.unownedApps, a.Name)
		}
		if a.HasShadow {
			d.shadowApps = append(d.shadowApps, a.Name)
		}
		if a.HasEOL {
			d.eolApps = append(d.eolApps, a.Name)
		}
		if a.VulnCounts["CRITICAL"] > 0 {
			d.critApps = append(d.critApps, a.Name)
		}
	}
}

func (d *complianceEvalData) populateKEVBuckets(vulns []VulnerabilitySummary) {
	kevAppSet := map[string]bool{}
	sawAnyKEV := false
	for _, v := range vulns {
		if !v.IsKEV {
			continue
		}
		sawAnyKEV = true
		if v.IsSuppressed {
			continue
		}
		hasActiveTarget := len(v.BlastRadius) == 0
		for _, br := range v.BlastRadius {
			if (VEXStatement{Status: br.VEXStatus}).IsSuppressing() {
				continue
			}
			hasActiveTarget = true
			if br.AppName != "" && !kevAppSet[br.AppName] {
				kevAppSet[br.AppName] = true
				d.kevApps = append(d.kevApps, br.AppName)
			}
		}
		if hasActiveTarget {
			d.activeKEVCount++
		}
	}
	if !sawAnyKEV {
		d.activeKEVCount = d.ov.KEVCount
	}
}

func (d *complianceEvalData) populateCertBuckets() {
	for _, c := range d.certs {
		lbl := fmt.Sprintf("%s (%s:%d)", c.SubjectCN, c.Hostname, c.Port)
		if isCertWeakClassic(c) {
			d.weakCerts = append(d.weakCerts, lbl)
		}
		if c.IsExpired || c.Status == "expired" {
			d.expiredCerts = append(d.expiredCerts, lbl)
		} else if c.Status == "expiring_soon" || c.WeakAlgo {
			d.soonCerts = append(d.soonCerts, lbl)
		}
	}
}

func (d *complianceEvalData) evalInventoryFreshness(id, art, title string) ComplianceControl {
	status := "PASS"
	if len(d.hosts) == 0 || len(d.staleHostNames) > 0 {
		status = "WARN"
	}
	return makeComplianceControl(id, art, title, status,
		fmt.Sprintf("%d/%d hosts reported <24h", d.freshHosts, len(d.hosts)),
		"Continuous agent discovery confirms live OS, process, and served-folder telemetry freshness.",
		d.staleHostNames)
}

func (d *complianceEvalData) evalSBOMCoverage(id, art, title string) ComplianceControl {
	covered := len(d.apps) - len(d.noSBOMApps)
	status := "PASS"
	if len(d.apps) == 0 {
		status = "WARN"
	} else if len(d.noSBOMApps) > 0 {
		status = "FAIL"
	}
	return makeComplianceControl(id, art, title, status,
		fmt.Sprintf("%d/%d apps with CycloneDX 1.6 SBOM", covered, len(d.apps)),
		"Every production workload must maintain an accurate third-party library & OS package bill of materials.",
		d.noSBOMApps)
}

func (d *complianceEvalData) evalKEVZero(id, art, title string) ComplianceControl {
	status := "PASS"
	if d.activeKEVCount > 0 {
		status = "FAIL"
	}
	return makeComplianceControl(id, art, title, status,
		fmt.Sprintf("%d active CISA KEVs", d.activeKEVCount),
		"Actively exploited vulnerabilities (CISA KEV) require immediate emergency remediation.",
		d.kevApps)
}

func (d *complianceEvalData) evalCritCVE(id, art, title string) ComplianceControl {
	crit := d.ov.SeverityCounts["CRITICAL"]
	status := "PASS"
	if crit > 0 {
		status = "FAIL"
	}
	return makeComplianceControl(id, art, title, status,
		fmt.Sprintf("%d CRITICAL CVE instances", crit),
		"Critical severity CVEs must be patched within policy SLA across production workloads.",
		d.critApps)
}

func (d *complianceEvalData) evalEOLZero(id, art, title string) ComplianceControl {
	status := "PASS"
	if d.ov.EOLProcesses > 0 || d.ov.EOLHosts > 0 {
		status = "FAIL"
	}
	return makeComplianceControl(id, art, title, status,
		fmt.Sprintf("%d EOL runtimes · %d EOL hosts", d.ov.EOLProcesses, d.ov.EOLHosts),
		"Unsupported End-of-Life runtimes and operating systems lack upstream security maintenance.",
		d.eolApps)
}

func (d *complianceEvalData) evalShadowOwnership(id, art, title string) ComplianceControl {
	combined := append([]string{}, d.shadowApps...)
	for _, u := range d.unownedApps {
		if !containsStr(combined, u) {
			combined = append(combined, u)
		}
	}
	status := "PASS"
	if len(d.shadowApps) > 0 {
		status = "FAIL"
	} else if len(d.unownedApps) > 0 {
		status = "WARN"
	}
	return makeComplianceControl(id, art, title, status,
		fmt.Sprintf("%d shadow procs · %d unowned apps", d.ov.ShadowProcesses, len(d.unownedApps)),
		"All running software must map to a formal owning team & application identity.",
		combined)
}

func (d *complianceEvalData) evalTLSHygiene(id, art, title string) ComplianceControl {
	status := "PASS"
	affected := append([]string{}, d.expiredCerts...)
	if len(d.expiredCerts) > 0 {
		status = "FAIL"
	} else if len(d.soonCerts) > 0 {
		status = "WARN"
		affected = d.soonCerts
	}
	return makeComplianceControl(id, art, title, status,
		fmt.Sprintf("%d expired · %d expiring ≤14d (%d total certs)", len(d.expiredCerts), len(d.soonCerts), len(d.certs)),
		"TLS certificates protecting production endpoints must remain valid with modern cryptographic algorithms.",
		affected)
}

func (d *complianceEvalData) evalWeakCryptoZero(id, art, title string) ComplianceControl {
	affected := append([]string{}, d.expiredCerts...)
	for _, w := range d.weakCerts {
		if !containsStr(affected, w) {
			affected = append(affected, w)
		}
	}
	weakLibs, qScore := 0, 100
	if d.extra.cbom != nil {
		qScore = d.extra.cbom.Summary.QuantumReadinessScore
		for _, lib := range d.extra.cbom.CryptoLibraries {
			if lib.QuantumStatus != "weak_classic" {
				continue
			}
			weakLibs++
			lbl := fmt.Sprintf("%s (%s@%s)", lib.AppName, lib.Name, lib.Version)
			if !containsStr(affected, lbl) {
				affected = append(affected, lbl)
			}
		}
	}
	status := "PASS"
	if len(d.expiredCerts) > 0 || len(d.weakCerts) > 0 || weakLibs > 0 {
		status = "FAIL"
	} else if len(d.soonCerts) > 0 {
		status = "WARN"
		affected = d.soonCerts
	}
	return makeComplianceControl(id, art, title, status,
		fmt.Sprintf("%d weak crypto · %d expired · PQC score %d/100", len(d.weakCerts)+weakLibs, len(d.expiredCerts), qScore),
		"Endpoints must enforce TLS 1.2/1.3, RSA >= 2048 or ECDSA P-256+, SHA-256+ signatures, valid certificates, and PQC migration readiness.",
		affected)
}

func (d *complianceEvalData) evalPostureHardening(id, art, title string) ComplianceControl {
	var critFindings, highFindings int
	var affected []string
	if d.extra.posture != nil {
		for _, f := range d.extra.posture.Findings {
			sev := strings.ToUpper(f.Severity)
			if sev != "CRITICAL" && sev != "HIGH" {
				continue
			}
			if sev == "CRITICAL" {
				critFindings++
			} else {
				highFindings++
			}
			if f.AppName != "" && !containsStr(affected, f.AppName) {
				affected = append(affected, f.AppName)
			}
		}
	}
	status := "PASS"
	if critFindings > 0 {
		status = "FAIL"
	} else if highFindings > 0 {
		status = "WARN"
	}
	return makeComplianceControl(id, art, title, status,
		fmt.Sprintf("%d CRITICAL · %d HIGH runtime hardening findings", critFindings, highFindings),
		"Workloads must avoid root/privileged execution, exposed debuggers, plaintext credentials, and exposed MCP/AI endpoints.",
		affected)
}

func (d *complianceEvalData) evalProvenanceCoverage(id, art, title string) ComplianceControl {
	appHasProv := map[string]bool{}
	for _, p := range d.extra.procs {
		if p.GitRepo != "" || p.GitCommit != "" {
			appHasProv[p.AppID] = true
		}
	}
	var missing []string
	for _, a := range d.apps {
		if (a.ComponentCount == 0 || (len(d.extra.procs) > 0 && !appHasProv[a.ID])) && !containsStr(missing, a.Name) {
			missing = append(missing, a.Name)
		}
	}
	status := "PASS"
	if len(d.apps) == 0 {
		status = "WARN"
	} else if len(d.noSBOMApps) > 0 {
		status = "FAIL"
	} else if len(missing) > 0 {
		status = "WARN"
	}
	return makeComplianceControl(id, art, title, status,
		fmt.Sprintf("%d/%d apps with SBOM & build provenance", len(d.apps)-len(missing), len(d.apps)),
		"Production software deployments must maintain CycloneDX SBOMs and verifiable source/commit provenance.",
		missing)
}

func (d *complianceEvalData) evalAIInventory(id, art, title string) ComplianceControl {
	aiCount, mlModels := 0, 0
	var unownedAI []string
	if d.extra.aiRadar != nil {
		aiCount = d.extra.aiRadar.Summary.TotalAIApps
		mlModels = d.extra.aiRadar.Summary.MLBOMModels
		for _, lm := range d.extra.aiRadar.LocalModels {
			if (lm.Team == "" || strings.EqualFold(lm.Team, "unassigned")) && !containsStr(unownedAI, lm.AppName) {
				unownedAI = append(unownedAI, lm.AppName)
			}
		}
		for _, w := range d.extra.aiRadar.SaaSLLMWorkloads {
			if w.IsShadow && !containsStr(unownedAI, w.AppName) {
				unownedAI = append(unownedAI, w.AppName)
			}
		}
	}
	status := "PASS"
	if len(unownedAI) > 0 {
		status = "WARN"
	}
	return makeComplianceControl(id, art, title, status,
		fmt.Sprintf("%d AI workloads · %d ML-BOM models · %d unowned", aiCount, mlModels, len(unownedAI)),
		"All AI inference engines, ML-BOM model weights, and SaaS LLM integrations must be catalogued with accountable owners.",
		unownedAI)
}

func (d *complianceEvalData) evalMCPHardening(id, art, title string) ComplianceControl {
	exposedMCP, exposedInf := 0, 0
	var affected []string
	if d.extra.aiRadar != nil {
		for _, m := range d.extra.aiRadar.MCPServers {
			if m.HardeningStatus == "CRITICAL" || m.HardeningStatus == "HIGH" {
				exposedMCP++
				if !containsStr(affected, m.AppName) {
					affected = append(affected, m.AppName)
				}
			}
		}
		for _, lm := range d.extra.aiRadar.LocalModels {
			if lm.Kind == "inference_server" && (lm.Exposure == "internet-exposed" || lm.Exposure == "network-exposed") {
				exposedInf++
				if !containsStr(affected, lm.AppName) {
					affected = append(affected, lm.AppName)
				}
			}
		}
	}
	status := "PASS"
	if exposedMCP > 0 {
		status = "FAIL"
	} else if exposedInf > 0 {
		status = "WARN"
	}
	return makeComplianceControl(id, art, title, status,
		fmt.Sprintf("%d unhardened/exposed MCP servers · %d exposed local inference engines", exposedMCP, exposedInf),
		"AI inference endpoints and MCP tool servers must enforce network isolation, authentication, and non-root execution.",
		affected)
}

func (d *complianceEvalData) evalShadowAIZero(id, art, title string) ComplianceControl {
	shadowSDKs, egressCount := 0, 0
	var affected []string
	if d.extra.aiRadar != nil {
		egressCount = len(d.extra.aiRadar.ExternalLLMEgress)
		for _, w := range d.extra.aiRadar.SaaSLLMWorkloads {
			if w.IsShadow {
				shadowSDKs++
				if !containsStr(affected, w.AppName) {
					affected = append(affected, w.AppName)
				}
			}
		}
	}
	status := "PASS"
	if shadowSDKs > 0 {
		status = "FAIL"
	} else if egressCount > 0 {
		status = "WARN"
		for _, eg := range d.extra.aiRadar.ExternalLLMEgress {
			if !containsStr(affected, eg.SourceAppName) {
				affected = append(affected, eg.SourceAppName)
			}
		}
	}
	return makeComplianceControl(id, art, title, status,
		fmt.Sprintf("%d shadow AI workloads · %d external LLM API egress paths", shadowSDKs, egressCount),
		"External SaaS LLM SDKs and outbound AI API connections must be formally owned and approved under AI governance policy.",
		affected)
}

func (d *complianceEvalData) evalAIDataFlowZero(id, art, title string) ComplianceControl {
	critFlows, highFlows := 0, 0
	var affected []string
	if d.extra.aiRadar != nil {
		for _, f := range d.extra.aiRadar.AIDataFlowPaths {
			if strings.EqualFold(f.Severity, "CRITICAL") {
				critFlows++
			} else {
				highFlows++
			}
			if !containsStr(affected, f.AppName) {
				affected = append(affected, f.AppName)
			}
		}
	}
	status := "PASS"
	if critFlows > 0 {
		status = "FAIL"
	} else if highFlows > 0 {
		status = "WARN"
	}
	return makeComplianceControl(id, art, title, status,
		fmt.Sprintf("%d CRITICAL · %d HIGH datastore-to-external-AI flows", critFlows, highFlows),
		"Applications accessing Tier-1/production datastores must prevent unreviewed PII/regulated data exfiltration to external SaaS LLMs.",
		affected)
}

func (d *complianceEvalData) evalUnsafeModelZero(id, art, title string) ComplianceControl {
	unsafeCount := 0
	var affected []string
	if d.extra.aiRadar != nil {
		for _, lm := range d.extra.aiRadar.LocalModels {
			if !lm.UnsafeFormat {
				continue
			}
			unsafeCount++
			lbl := fmt.Sprintf("%s (%s)", lm.AppName, firstNonEmpty(lm.ModelName, lm.ModelFormat))
			if !containsStr(affected, lbl) {
				affected = append(affected, lbl)
			}
		}
	}
	status := "PASS"
	if unsafeCount > 0 {
		status = "FAIL"
	}
	return makeComplianceControl(id, art, title, status,
		fmt.Sprintf("%d unsafe pickle-serialized model artifacts", unsafeCount),
		"Production ML pipelines must load safe tensor formats (safetensors / GGUF / ONNX) rather than arbitrary-code-executing pickle weights (.pkl/.pt/.ckpt).",
		affected)
}

func (e complianceMetricEvaluators) evalByKey(key, id, art, title string) ComplianceControl {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "inventory_freshness":
		return e.inventoryFreshness(id, art, title)
	case "sbom_coverage":
		return e.sbomCoverage(id, art, title)
	case "kev_zero":
		return e.kevZero(id, art, title)
	case "critical_cves":
		return e.critCVE(id, art, title)
	case "eol_zero":
		return e.eolZero(id, art, title)
	case "shadow_ownership":
		return e.shadowOwnership(id, art, title)
	case "tls_hygiene":
		return e.tlsHygiene(id, art, title)
	case "weak_crypto_zero":
		return e.weakCryptoZero(id, art, title)
	case "posture_hardening":
		return e.postureHardening(id, art, title)
	case "provenance_coverage":
		return e.provenanceCoverage(id, art, title)
	case "ai_inventory":
		return e.aiInventory(id, art, title)
	case "mcp_hardening":
		return e.mcpHardening(id, art, title)
	case "shadow_ai_zero":
		return e.shadowAIZero(id, art, title)
	case "ai_data_flow_zero":
		return e.aiDataFlowZero(id, art, title)
	case "unsafe_model_zero":
		return e.unsafeModelZero(id, art, title)
	case "eo14412_dsa_zero":
		return e.eo14412DSAZero(id, art, title)
	case "eo14412_dh_zero":
		return e.eo14412DHZero(id, art, title)
	case "eo14412_ec_pairing_zero":
		return e.eo14412ECPairingZero(id, art, title)
	case "eo14412_accelerated_ecc":
		return e.eo14412AcceleratedECC(id, art, title)
	case "eo14412_pqc_transition":
		return e.eo14412PQCTransition(id, art, title)
	default:
		return ComplianceControl{
			ID: id, Article: art, Title: title, Status: "WARN",
			Metric: "unknown metric_check: " + key, Details: "Unsupported compliance metric check.", AffectedApps: []string{},
		}
	}
}

func evaluateComplianceFromDataWithExtra(fw string, ov *OverviewResponse, apps []AppSummary, hosts []HostSummary, vulns []VulnerabilitySummary, certs []TLSCertView, extra *complianceExtraContext) *ComplianceReport {
	fw = strings.ToLower(strings.TrimSpace(fw))
	now := time.Now().UTC()
	ev := buildComplianceEvaluators(ov, apps, hosts, vulns, certs, extra, now)

	var (
		title    string
		controls []ComplianceControl
	)
	switch fw {
	case "pci-dss", "pci":
		fw = "pci-dss"
		title = "PCI-DSS v4.0 — Software Inventory, SBOM & Vulnerability Controls"
		controls = []ComplianceControl{
			ev.inventoryFreshness("PCI-2.4", "Req. 2.4", "Accurate & Current System Component Inventory"),
			ev.sbomCoverage("PCI-6.3.2", "Req. 6.3.2", "Bespoke & Third-Party Software Component Inventory (SBOM)"),
			ev.kevZero("PCI-6.3.3-KEV", "Req. 6.3.3", "Zero Unresolved Actively Exploited Vulnerabilities (CISA KEV)"),
			ev.critCVE("PCI-6.3.3-CRIT", "Req. 6.3.3", "Critical Security Patches Applied Within 30-Day SLA"),
			ev.eolZero("PCI-6.2", "Req. 6.2 / 6.3", "No End-of-Life Runtimes or Operating Systems"),
			ev.tlsHygiene("PCI-4.2.1", "Req. 4.2.1", "Valid Strong Cryptography & TLS Certificates"),
		}
	case "iso27001", "iso":
		fw = "iso27001"
		title = "ISO/IEC 27001:2022 — Asset Inventory & Technical Vulnerability Management"
		controls = []ComplianceControl{
			ev.inventoryFreshness("ISO-A5.9-INV", "Annex A.5.9", "Continuous Live Information & ICT Asset Inventory"),
			ev.shadowOwnership("ISO-A5.9-OWN", "Annex A.5.9", "Formal Ownership Assigned (Zero Shadow IT)"),
			ev.sbomCoverage("ISO-A8.8-SBOM", "Annex A.8.8", "Software Bill of Materials Coverage"),
			ev.kevZero("ISO-A8.8-KEV", "Annex A.8.8", "Actively Exploited Vulnerability Remediation (CISA KEV)"),
			ev.eolZero("ISO-A8.8-EOL", "Annex A.8.8", "Lifecycle Management of Supported Software & OS"),
			ev.tlsHygiene("ISO-A8.24", "Annex A.8.24", "Cryptographic Key & TLS Certificate Validity"),
		}
	case "nis2":
		fw = "nis2"
		title = "EU NIS2 Directive — Supply-Chain Security & Vulnerability Handling"
		controls = []ComplianceControl{
			ev.inventoryFreshness("NIS2-21A", "Art. 21(2)(a)", "Continuous ICT Risk & Asset Visibility"),
			ev.sbomCoverage("NIS2-21D", "Art. 21(2)(d)", "Supply-Chain Dependency & CycloneDX SBOM Tracking"),
			ev.kevZero("NIS2-21E-KEV", "Art. 21(2)(e)", "Rapid Handling of Exploited Vulnerabilities (CISA KEV)"),
			ev.eolZero("NIS2-21E-EOL", "Art. 21(2)(e)", "Elimination of Unsupported Legacy Software"),
			ev.shadowOwnership("NIS2-21G", "Art. 21(2)(g)", "Cyber Hygiene & Shadow Workload Governance"),
			ev.tlsHygiene("NIS2-21H", "Art. 21(2)(h)", "Encryption & TLS Certificate Hygiene"),
		}
	case "soc2", "soc-2":
		fw = "soc2"
		title = "SOC 2 Type II — Trust Services Criteria (Security & Availability)"
		controls = []ComplianceControl{
			ev.postureHardening("SOC2-CC6.1", "CC6.1", "Logical Access, Least-Privilege & Runtime Hardening"),
			ev.weakCryptoZero("SOC2-CC6.6", "CC6.6", "Encryption in Transit, TLS Validity & Cryptographic Hygiene"),
			ev.kevZero("SOC2-CC7.1-KEV", "CC7.1", "Vulnerability Detection & CISA KEV Remediation"),
			ev.provenanceCoverage("SOC2-CC8.1", "CC8.1", "Change Management, SBOM & Build Provenance Governance"),
			ev.eolZero("SOC2-A1.2", "A1.2", "System Availability & End-of-Life Lifecycle Readiness"),
		}
	case "fca-pra", "fca", "pra", "ps21-3":
		fw = "fca-pra"
		title = "UK FCA / PRA Operational Resilience (PS21/3 & SS1/21)"
		controls = []ComplianceControl{
			ev.shadowOwnership("FCA-IBS-MAP", "SYSC 15A.4", "Important Business Service Mapping & Formal Ownership"),
			ev.sbomCoverage("FCA-SUPPLY-SBOM", "SS2/21", "Third-Party & Supply-Chain SBOM Transparency"),
			ev.eolZero("FCA-LEGACY-EOL", "SS1/21 §4", "Legacy & End-of-Life Technical Obsolescence Management"),
			ev.kevZero("FCA-CYBER-KEV", "SYSC 15A.2", "Cyber Resilience & Active Exploitation (CISA KEV) Exposure"),
			ev.weakCryptoZero("FCA-CRYPTO-TLS", "PS21/3", "Cryptographic Continuity, TLS Expiry & PQC Readiness"),
		}
	case "eu-ai-act", "ai-act", "eu_ai_act":
		fw = "eu-ai-act"
		title = "EU AI Act (Regulation (EU) 2024/1689) — AI Inventory, Security & Governance"
		controls = []ComplianceControl{
			ev.aiInventory("AIA-ART11-INV", "Art. 11 / Art. 53", "AI System, Inference & ML-BOM Model Inventory"),
			ev.mcpHardening("AIA-ART15-SEC", "Art. 15(4)", "AI Cybersecurity & Exposed MCP / Inference Controls"),
			ev.shadowAIZero("AIA-SHADOW-SDK", "Art. 9 / Art. 26", "Shadow AI SDK & Unapproved SaaS LLM Governance"),
			ev.aiDataFlowZero("AIA-DATA-FLOW", "Art. 10 / Art. 15", "Tier-1 Data-to-AI Exfiltration Protection"),
			ev.unsafeModelZero("AIA-SAFE-WEIGHTS", "Art. 15(5)", "Unsafe Model Weight (Pickle) Serialization Prevention"),
		}
	case "usg-pqc-eo14412", "eo14412", "eo-14412", "usg-pqc":
		fw = "usg-pqc-eo14412"
		title = "USG PQC / EO 14412 (Dec 2026) - Federal Post-Quantum Cryptography Triage"
		controls = []ComplianceControl{
			ev.eo14412DSAZero("EO14412-1", "USG Tier 1 (DSA)", "Zero Deprecated DSA Signatures & Host Keys"),
			ev.eo14412DHZero("EO14412-2", "USG Tier 1 (DH Groups)", "Zero Deprecated Diffie-Hellman Groups (IKE 22/23/24, MODP <2048, Weak SSH/TLS DH)"),
			ev.eo14412ECPairingZero("EO14412-3", "USG Tier 1 (EC Pairing)", "Zero Elliptic Curve Pairing-Based Cryptography in Production SBOMs"),
			ev.eo14412AcceleratedECC("EO14412-4", "USG Tier 2 (Accelerated ECC)", "Accelerated Migration Off P-256 / Ed25519 / Non-P-384/521 Curves"),
			ev.eo14412PQCTransition("EO14412-5", "NIST Exposure Prioritization & PQC Transition", "Internet-Facing PQC / Interim Bridge Readiness"),
		}
	default:
		fw = "dora"
		title = "EU DORA — Digital Operational Resilience Act (ICT Risk & Legacy Governance)"
		controls = []ComplianceControl{
			ev.inventoryFreshness("DORA-8.1", "Art. 8(1)", "Continuous Live ICT Asset & Runtime Identification"),
			ev.shadowOwnership("DORA-8.4", "Art. 8(4)", "Full Application Mapping & Zero Unmapped Shadow Workloads"),
			ev.eolZero("DORA-8.7", "Art. 8(7)", "Legacy ICT Systems & End-of-Life Risk Governance"),
			ev.sbomCoverage("DORA-9.2", "Art. 9(2)", "Software Component Transparency (CycloneDX 1.6 SBOMs)"),
			ev.kevZero("DORA-9.4-KEV", "Art. 9(4)", "Zero Unpatched Actively Exploited Vulnerabilities (CISA KEV)"),
			ev.tlsHygiene("DORA-9.4-TLS", "Art. 9(4)", "Transport Encryption & Certificate Expiry Protection"),
		}
	}

	return finalizeComplianceReport(fw, title, "builtin", controls, now)
}

func evaluateCustomCompliancePack(pack ComplianceFrameworkDef, ov *OverviewResponse, apps []AppSummary, hosts []HostSummary, vulns []VulnerabilitySummary, certs []TLSCertView, extra *complianceExtraContext) *ComplianceReport {
	now := time.Now().UTC()
	ev := buildComplianceEvaluators(ov, apps, hosts, vulns, certs, extra, now)
	controls := make([]ComplianceControl, 0, len(pack.Controls))

	for _, cdef := range pack.Controls {
		if cdef.MetricCheck != "" {
			ctrl := ev.evalByKey(cdef.MetricCheck, cdef.ID, cdef.Article, cdef.Title)
			if cdef.Description != "" {
				ctrl.Details = cdef.Description
			}
			controls = append(controls, ctrl)
			continue
		}

		// Declarative PolicyMatch predicate evaluation
		rule := PolicyRule{
			ID:          cdef.ID,
			Name:        cdef.Title,
			Severity:    "high",
			Enabled:     true,
			Type:        "custom_predicate",
			Description: cdef.Description,
			Match:       cdef.Match,
		}
		var violations []PolicyViolation
		if extra != nil && extra.dataset != nil {
			violations = evaluatePredicateMatch(rule, cdef.Match, extra.dataset, "")
		}
		affected := []string{}
		for _, v := range violations {
			if v.AppName != "" && !containsStr(affected, v.AppName) {
				affected = append(affected, v.AppName)
			}
		}
		count := len(violations)
		failThresh := cdef.FailThreshold
		warnThresh := cdef.WarnThreshold
		if failThresh <= 0 && warnThresh <= 0 {
			failThresh = 1
		}
		status := "PASS"
		if failThresh > 0 && count >= failThresh {
			status = "FAIL"
		} else if warnThresh > 0 && count >= warnThresh {
			status = "WARN"
		}
		metric := fmt.Sprintf("%d matching violation(s)", count)
		if count == 0 {
			metric = "0 violations (compliant)"
		}
		details := cdef.Description
		if details == "" {
			details = "Evaluated via Karon declarative YAML compliance predicate engine."
		}
		controls = append(controls, ComplianceControl{
			ID:           cdef.ID,
			Article:      cdef.Article,
			Title:        cdef.Title,
			Status:       status,
			Metric:       metric,
			Details:      details,
			AffectedApps: affected,
		})
	}

	return finalizeComplianceReport(pack.ID, pack.Title, "custom", controls, now)
}

func finalizeComplianceReport(fw, title, source string, controls []ComplianceControl, now time.Time) *ComplianceReport {
	report := &ComplianceReport{
		Framework:     fw,
		Title:         title,
		Source:        source,
		GeneratedAt:   now.Format(time.RFC3339),
		TotalControls: len(controls),
		Controls:      controls,
	}
	points := 0
	for _, c := range controls {
		switch c.Status {
		case "PASS":
			report.PassedControls++
			points += 100
		case "WARN":
			report.WarnControls++
			points += 50
		default:
			report.FailedControls++
		}
	}
	if len(controls) > 0 {
		report.ScorePercent = points / len(controls)
	}

	// Compute tamper-evident SHA-256 digest over deterministic control evidence
	canonical, _ := json.Marshal(struct {
		Framework   string              `json:"framework"`
		GeneratedAt string              `json:"generated_at"`
		Score       int                 `json:"score"`
		Controls    []ComplianceControl `json:"controls"`
	}{report.Framework, report.GeneratedAt, report.ScorePercent, report.Controls})
	sum := sha256.Sum256(canonical)
	report.SHA256Digest = hex.EncodeToString(sum[:])
	report.MarkdownReport = renderComplianceMarkdown(report)
	return report
}

func renderComplianceMarkdown(r *ComplianceReport) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# Karon Compliance Audit Evidence Pack — %s\n\n", strings.ToUpper(r.Framework))
	fmt.Fprintf(&sb, "- **Standard**: %s\n", r.Title)
	fmt.Fprintf(&sb, "- **Generated At (UTC)**: `%s`\n", r.GeneratedAt)
	fmt.Fprintf(&sb, "- **Overall Score**: **%d%%** (%d PASS · %d WARN · %d FAIL)\n", r.ScorePercent, r.PassedControls, r.WarnControls, r.FailedControls)
	fmt.Fprintf(&sb, "- **Evidence SHA-256 Digest**: `%s`\n\n", r.SHA256Digest)
	sb.WriteString("| Control | Article | Status | Live Metric | Findings |\n| :--- | :--- | :--- | :--- | :--- |\n")
	for _, c := range r.Controls {
		aff := "None"
		if len(c.AffectedApps) > 0 {
			aff = strings.Join(c.AffectedApps, ", ")
		}
		fmt.Fprintf(&sb, "| `%s` %s | %s | **%s** | %s | %s |\n", c.ID, c.Title, c.Article, c.Status, c.Metric, aff)
	}
	return sb.String()
}
