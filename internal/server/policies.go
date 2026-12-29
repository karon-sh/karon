package server

import (
	"context"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// PolicyMatch defines composable AND-ed declarative predicates for custom YAML policies and compliance controls.
type PolicyMatch struct {
	Environment        string   `yaml:"environment,omitempty" json:"environment,omitempty"`
	Criticality        string   `yaml:"criticality,omitempty" json:"criticality,omitempty"`
	BusinessUnit       string   `yaml:"business_unit,omitempty" json:"business_unit,omitempty"`
	Team               string   `yaml:"team,omitempty" json:"team,omitempty"`
	Platform           string   `yaml:"platform,omitempty" json:"platform,omitempty"`
	Runtime            string   `yaml:"runtime,omitempty" json:"runtime,omitempty"`
	RuntimeVersionLT   string   `yaml:"runtime_version_lt,omitempty" json:"runtime_version_lt,omitempty"`
	ComponentMatch     string   `yaml:"component_match,omitempty" json:"component_match,omitempty"`
	LicenseIn          []string `yaml:"license_in,omitempty" json:"license_in,omitempty"`
	ExposureIn         []string `yaml:"exposure_in,omitempty" json:"exposure_in,omitempty"`
	PostureCheckIn     []string `yaml:"posture_check_in,omitempty" json:"posture_check_in,omitempty"`
	MaxTLSDays         int      `yaml:"max_tls_days,omitempty" json:"max_tls_days,omitempty"`
	WeakCrypto         bool     `yaml:"weak_crypto,omitempty" json:"weak_crypto,omitempty"`
	QuantumVulnerable  bool     `yaml:"quantum_vulnerable,omitempty" json:"quantum_vulnerable,omitempty"`
	AISDKDetected      bool     `yaml:"ai_sdk_detected,omitempty" json:"ai_sdk_detected,omitempty"`
	MCPServerDetected  bool     `yaml:"mcp_server_detected,omitempty" json:"mcp_server_detected,omitempty"`
	MinCVSS            float64  `yaml:"min_cvss,omitempty" json:"min_cvss,omitempty"`
	RequireLoaded      bool     `yaml:"require_loaded,omitempty" json:"require_loaded,omitempty"`
	RequireSignedImage bool     `yaml:"require_signed_image,omitempty" json:"require_signed_image,omitempty"`
}

// PolicyRule defines a single declarative runtime governance rule.
type PolicyRule struct {
	ID          string       `yaml:"id" json:"id"`
	Name        string       `yaml:"name" json:"name"`
	Severity    string       `yaml:"severity" json:"severity"` // critical, high, medium, low
	Enabled     bool         `yaml:"enabled" json:"enabled"`
	Type        string       `yaml:"type" json:"type"` // no_kev_exposed, no_prod_eol, no_expiring_tls, no_high_risk_license, no_shadow_procs, require_provenance, no_critical_posture, no_mutable_container_tags, no_weak_crypto, no_exposed_mcp_servers, custom_predicate
	MaxDays     int          `yaml:"max_days,omitempty" json:"max_days,omitempty"`
	Environment string       `yaml:"environment,omitempty" json:"environment,omitempty"`
	Criticality string       `yaml:"criticality,omitempty" json:"criticality,omitempty"`
	Description string       `yaml:"description" json:"description"`
	Remediation string       `yaml:"remediation,omitempty" json:"remediation,omitempty"`
	Match       *PolicyMatch `yaml:"match,omitempty" json:"match,omitempty"`
}

// PolicyViolation captures one concrete policy failure tied to an application/host.
type PolicyViolation struct {
	RuleID      string `json:"rule_id"`
	RuleName    string `json:"rule_name"`
	Severity    string `json:"severity"`
	AppID       string `json:"app_id"`
	AppName     string `json:"app_name"`
	Environment string `json:"environment"`
	Team        string `json:"team"`
	Target      string `json:"target"`
	Message     string `json:"message"`
	Remediation string `json:"remediation"`
}

// PolicyRuleResult summarizes PASS/FAIL status for one policy rule.
type PolicyRuleResult struct {
	Rule           PolicyRule        `json:"rule"`
	Status         string            `json:"status"` // PASS, FAIL
	ViolationCount int               `json:"violation_count"`
	Violations     []PolicyViolation `json:"violations"`
}

// PolicyEvaluationReport is returned by GET /api/v1/policies/evaluate for dashboards and CI/CD gates.
type PolicyEvaluationReport struct {
	OverallStatus   string             `json:"overall_status"` // PASS, FAIL
	FailOnThreshold string             `json:"fail_on"`
	PolicySource    string             `json:"policy_source"`
	EvaluatedAt     string             `json:"evaluated_at"`
	TotalRules      int                `json:"total_rules"`
	PassedRules     int                `json:"passed_rules"`
	FailedRules     int                `json:"failed_rules"`
	TotalViolations int                `json:"total_violations"`
	Results         []PolicyRuleResult `json:"results"`
}

// PolicyPredicateField documents one declarative YAML predicate field for GET /api/v1/policies/schema.
type PolicyPredicateField struct {
	YAMLKey     string `json:"yaml_key"`
	Type        string `json:"type"`
	Description string `json:"description"`
	Example     string `json:"example"`
}

// PolicySchemaResponse describes supported policy rule types, predicate fields, and a starter YAML template.
type PolicySchemaResponse struct {
	SupportedTypes []string               `json:"supported_types"`
	Predicates     []PolicyPredicateField `json:"predicates"`
	StarterYAML    string                 `json:"starter_yaml"`
}

// GetPolicySchema returns self-documenting schema metadata and a copyable starter YAML policy file.
func GetPolicySchema() PolicySchemaResponse {
	return PolicySchemaResponse{
		SupportedTypes: []string{
			"no_kev_exposed",
			"no_prod_eol",
			"no_expiring_tls",
			"no_high_risk_license",
			"no_shadow_procs",
			"require_provenance",
			"no_critical_posture",
			"no_mutable_container_tags",
			"no_weak_crypto",
			"no_exposed_mcp_servers",
			"custom_predicate",
		},
		Predicates: []PolicyPredicateField{
			{YAMLKey: "environment", Type: "string", Description: "Filter by application environment (case-insensitive)", Example: "prod"},
			{YAMLKey: "criticality", Type: "string", Description: "Filter by application criticality tier", Example: "tier-1"},
			{YAMLKey: "business_unit", Type: "string", Description: "Filter by business unit / domain", Example: "Retail Banking"},
			{YAMLKey: "team", Type: "string", Description: "Filter by owning engineering team", Example: "payments-core"},
			{YAMLKey: "platform", Type: "string", Description: "Filter by infrastructure platform (kubernetes, aws, vmware, bare-metal, ibm-zos, ...)", Example: "kubernetes"},
			{YAMLKey: "runtime", Type: "string", Description: "Match live process runtime name", Example: "java"},
			{YAMLKey: "runtime_version_lt", Type: "string", Description: "Match live processes running a version lower than this semver/numeric threshold", Example: "17"},
			{YAMLKey: "component_match", Type: "string", Description: "Substring or glob pattern matching SBOM component name or PURL", Example: "log4j*"},
			{YAMLKey: "license_in", Type: "[]string", Description: "Match SBOM components carrying any of the listed SPDX license IDs/prefixes", Example: `["AGPL-3.0", "SSPL-1.0"]`},
			{YAMLKey: "exposure_in", Type: "[]string", Description: "Match workloads with network reachability in list (internet, network, loopback, none)", Example: `["internet", "network"]`},
			{YAMLKey: "posture_check_in", Type: "[]string", Description: "Match live runtime posture finding check IDs", Example: `["mcp-server-exposed", "weak-crypto-key"]`},
			{YAMLKey: "max_tls_days", Type: "int", Description: "Match expired TLS certificates or certificates expiring within N days", Example: "30"},
			{YAMLKey: "weak_crypto", Type: "bool", Description: "Match weak classical cryptography (RSA < 2048, DSA, SHA-1/MD5, TLS 1.0/1.1, EOL OpenSSL 1.0)", Example: "true"},
			{YAMLKey: "quantum_vulnerable", Type: "bool", Description: "Match quantum-vulnerable or weak classical TLS certs and crypto libraries", Example: "true"},
			{YAMLKey: "ai_sdk_detected", Type: "bool", Description: "Match applications shipping external SaaS LLM or AI agent SDKs", Example: "true"},
			{YAMLKey: "mcp_server_detected", Type: "bool", Description: "Match live Model Context Protocol (MCP) servers or apps bundling MCP SDKs", Example: "true"},
			{YAMLKey: "min_cvss", Type: "float64", Description: "Match non-VEX-suppressed CVEs with CVSS score >= threshold", Example: "9.0"},
			{YAMLKey: "require_loaded", Type: "bool", Description: "Restrict component_match / license_in / min_cvss checks to libraries confirmed loaded in memory", Example: "true"},
			{YAMLKey: "require_signed_image", Type: "bool", Description: "Flag container workloads whose image signature verification is missing or false", Example: "true"},
		},
		StarterYAML: `# Karon Custom Runtime Governance Policies (pass via --policy-file or KARON_POLICY_FILE)
rules:
  - id: require-java-17-prod
    name: Production Java Workloads Must Run Java 17+
    severity: high
    enabled: true
    type: custom_predicate
    description: Flag any production workload still running a Java runtime older than 17.
    remediation: Upgrade JVM to Java 21 LTS and rebuild deployment artifacts.
    match:
      environment: prod
      runtime: java
      runtime_version_lt: "17"

  - id: no-tier1-shadow-ai-sdk
    name: No Unapproved SaaS LLM SDKs on Tier-1 Exposed Workloads
    severity: critical
    enabled: true
    type: custom_predicate
    description: Block external SaaS LLM SDKs on internet/network-exposed Tier-1 production services without AI governance sign-off.
    remediation: Route inference through an approved internal AI gateway or record EU AI Act compliance review.
    match:
      environment: prod
      criticality: tier-1
      exposure_in: ["internet", "network"]
      ai_sdk_detected: true

  - id: no-weak-crypto
    name: Zero Weak Classical Cryptography (RSA < 2048, SHA-1, TLS 1.0/1.1)
    severity: high
    enabled: true
    type: no_weak_crypto
    description: Flag weak classical TLS certificates, deprecated TLS 1.0/1.1 protocols, and EOL crypto libraries.

  - id: no-exposed-mcp-servers
    name: Zero Network/Internet-Exposed MCP Servers
    severity: critical
    enabled: true
    type: no_exposed_mcp_servers
    description: Block Model Context Protocol (MCP) tool servers bound to non-loopback network interfaces.
`,
	}
}

// DefaultPolicyRules returns Karon's built-in enterprise runtime governance rules.
func DefaultPolicyRules() []PolicyRule {
	return []PolicyRule{
		{
			ID:          "no-kev-exposed",
			Name:        "Zero CISA KEV on Network/Internet-Exposed Apps",
			Severity:    "critical",
			Enabled:     true,
			Type:        "no_kev_exposed",
			Description: "Block or escalate any actively exploited CISA KEV vulnerability present on a network-listening application.",
		},
		{
			ID:          "no-prod-eol-runtimes",
			Name:        "Zero End-of-Life Runtimes in Production",
			Severity:    "high",
			Enabled:     true,
			Type:        "no_prod_eol",
			Environment: "prod",
			Description: "Production workloads must run vendor-supported runtime cycles (no EOL Java 8, Node 18, Python 3.8, .NET 6, etc.).",
		},
		{
			ID:          "no-expiring-tls-14d",
			Name:        "No Expired or <14-Day Expiring TLS Certificates",
			Severity:    "high",
			Enabled:     true,
			Type:        "no_expiring_tls",
			MaxDays:     14,
			Description: "All observed TLS/X.509 certificates must have at least 14 days remaining before expiry.",
		},
		{
			ID:          "no-high-risk-licenses-tier1",
			Name:        "No Strong Copyleft / Source-Available Licenses in Production",
			Severity:    "high",
			Enabled:     true,
			Type:        "no_high_risk_license",
			Environment: "prod",
			Description: "Flag AGPL, GPL, SSPL, and BSL/source-available libraries running in production workloads for legal review.",
		},
		{
			ID:          "no-shadow-unmapped",
			Name:        "Zero Unmapped Shadow Processes",
			Severity:    "medium",
			Enabled:     true,
			Type:        "no_shadow_procs",
			Description: "Every running process on managed hosts must map to a known application and owning team.",
		},
		{
			ID:          "require-git-provenance",
			Name:        "Verifiable Git / Build Provenance in Production",
			Severity:    "low",
			Enabled:     true,
			Type:        "require_provenance",
			Environment: "prod",
			Description: "Production workloads should expose traceable source repository or commit SHA metadata.",
		},
		{
			ID:          "no-critical-posture",
			Name:        "Zero Critical Runtime Misconfigurations (Debuggers / Privileged / Unencrypted DBs)",
			Severity:    "critical",
			Enabled:     true,
			Type:        "no_critical_posture",
			Description: "Block exposed remote debuggers (JDWP/inspect/debugpy), privileged containers, and unencrypted internet-exposed datastores.",
		},
		{
			ID:          "no-mutable-container-tags",
			Name:        "No Mutable (:latest) or Unpinned Container Images in Production",
			Severity:    "high",
			Enabled:     true,
			Type:        "no_mutable_container_tags",
			Environment: "prod",
			Description: "Production containers must pin immutable @sha256 image digests instead of mutable tags like :latest or untagged references.",
		},
		{
			ID:          "no-weak-crypto",
			Name:        "Zero Weak Classical Cryptography (RSA < 2048, SHA-1, TLS 1.0/1.1)",
			Severity:    "high",
			Enabled:     true,
			Type:        "no_weak_crypto",
			Description: "Flag weak classical TLS/X.509 certificates (RSA < 2048, DSA, MD5/SHA-1 signatures), deprecated TLS 1.0/1.1 protocols, and EOL cryptographic libraries.",
		},
		{
			ID:          "no-exposed-mcp-servers",
			Name:        "Zero Network/Internet-Exposed MCP Servers",
			Severity:    "critical",
			Enabled:     true,
			Type:        "no_exposed_mcp_servers",
			Description: "Block Model Context Protocol (MCP) tool servers bound to non-loopback network or internet interfaces.",
		},
	}
}

// LoadPolicyRulesStrict loads custom YAML policy rules and returns an error if an explicit path cannot be read or parsed.
func LoadPolicyRulesStrict(path string) ([]PolicyRule, string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return DefaultPolicyRules(), "built-in-enterprise-defaults", nil
	}
	data, err := os.ReadFile(trimmed)
	if err != nil {
		return nil, "", err
	}
	var doc struct {
		Rules []PolicyRule `yaml:"rules"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, "", err
	}
	if len(doc.Rules) == 0 {
		return nil, "", fmt.Errorf("policy file %s contains zero rules", trimmed)
	}
	return doc.Rules, trimmed, nil
}

// LoadPolicyRules loads custom YAML policy rules if path is set, falling back to DefaultPolicyRules.
func LoadPolicyRules(path string) ([]PolicyRule, string) {
	rules, src, err := LoadPolicyRulesStrict(path)
	if err != nil {
		return DefaultPolicyRules(), "built-in-enterprise-defaults"
	}
	return rules, src
}

// policyEvalDataset holds preloaded inventory slices shared across declarative policy & custom compliance evaluations.
type policyEvalDataset struct {
	apps            []AppSummary
	appByID         map[string]AppSummary
	procs           []ProcessView
	procsByApp      map[string][]ProcessView
	comps           []ComponentView
	compsByApp      map[string][]ComponentView
	vulns           []VulnerabilitySummary
	certs           []TLSCertView
	certsByApp      map[string][]TLSCertView
	licSummary      *LicenseSummaryResponse
	postureAll      *PostureSummaryResponse
	postureByApp    map[string][]SecurityFindingView
	activeVEX       map[string]VEXStatement
	cbom            *CBOMReport
	cryptoLibsByApp map[string][]CBOMCryptoLibrary
	aiRadar         *AIRadarReport
	saasByApp       map[string]AISaaSLLMWorkload
	mcpByApp        map[string][]AIMCPServerView
}

func (s *Store) loadPolicyEvalDataset(ctx context.Context, acc AccessContext, appFilter string, needComps bool) (*policyEvalDataset, error) {
	allApps, err := s.ListApps(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	ds := &policyEvalDataset{
		apps:            make([]AppSummary, 0, len(allApps)),
		appByID:         make(map[string]AppSummary, len(allApps)),
		procsByApp:      map[string][]ProcessView{},
		compsByApp:      map[string][]ComponentView{},
		certsByApp:      map[string][]TLSCertView{},
		postureByApp:    map[string][]SecurityFindingView{},
		cryptoLibsByApp: map[string][]CBOMCryptoLibrary{},
		saasByApp:       map[string]AISaaSLLMWorkload{},
		mcpByApp:        map[string][]AIMCPServerView{},
	}
	for _, a := range allApps {
		if acc.CanAccessTeam(a.Team) {
			ds.apps = append(ds.apps, a)
			ds.appByID[a.ID] = a
		}
	}

	s.loadPolicyDatasetProcessesAndCerts(ctx, ds, acc, appFilter)
	s.loadPolicyDatasetSecurity(ctx, ds, acc, appFilter, needComps)
	return ds, nil
}

func (s *Store) loadPolicyDatasetProcessesAndCerts(ctx context.Context, ds *policyEvalDataset, acc AccessContext, appFilter string) {
	allProcs, _ := s.queryProcesses(ctx, "")
	for _, p := range allProcs {
		if _, ok := ds.appByID[p.AppID]; !ok {
			continue
		}
		ds.procs = append(ds.procs, p)
		ds.procsByApp[p.AppID] = append(ds.procsByApp[p.AppID], p)
	}

	allVulns, _ := s.ListVulnerabilities(ctx, "", "", appFilter)
	ds.vulns = FilterVulnerabilitiesForAccess(allVulns, acc)

	allCerts, _ := s.ListTLSCerts(ctx, appFilter)
	for _, c := range allCerts {
		a, ok := ds.appByID[c.AppID]
		if !ok {
			continue
		}
		if c.Team == "" {
			c.Team = a.Team
		}
		ds.certs = append(ds.certs, c)
		ds.certsByApp[c.AppID] = append(ds.certsByApp[c.AppID], c)
	}
}

func (s *Store) loadPolicyDatasetSecurity(ctx context.Context, ds *policyEvalDataset, acc AccessContext, appFilter string, needComps bool) {
	lic, _ := s.GetLicenseSummary(ctx, "high")
	if lic != nil && acc.IsTeamScoped() {
		lic, _ = s.FilterLicensesForAccess(ctx, lic, acc)
	}
	ds.licSummary = lic

	if posture, _ := s.GetPostureSummary(ctx, "", appFilter); posture != nil {
		filtered := &PostureSummaryResponse{
			SeverityCounts: map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
			CheckCounts:    map[string]int{},
			Findings:       []SecurityFindingView{},
		}
		for _, f := range posture.Findings {
			if _, ok := ds.appByID[f.AppID]; !ok {
				continue
			}
			filtered.Findings = append(filtered.Findings, f)
			filtered.SeverityCounts[strings.ToUpper(f.Severity)]++
			filtered.CheckCounts[f.CheckID]++
			ds.postureByApp[f.AppID] = append(ds.postureByApp[f.AppID], f)
		}
		filtered.TotalFindings = len(filtered.Findings)
		ds.postureAll = filtered
	}

	ds.activeVEX, _ = s.ActiveVEXMap(ctx)

	if cbom, _ := s.GetCBOMReport(ctx, acc); cbom != nil {
		ds.cbom = cbom
		for _, lib := range cbom.CryptoLibraries {
			ds.cryptoLibsByApp[lib.AppID] = append(ds.cryptoLibsByApp[lib.AppID], lib)
		}
	}

	if ai, _ := s.GetAIRadar(ctx, acc); ai != nil {
		ds.aiRadar = ai
		for _, w := range ai.SaaSLLMWorkloads {
			ds.saasByApp[w.AppID] = w
		}
		for _, m := range ai.MCPServers {
			ds.mcpByApp[m.AppID] = append(ds.mcpByApp[m.AppID], m)
		}
	}

	if needComps {
		comps, _ := s.ListComponentsForAccess(ctx, "", "", appFilter, 5000, 0, acc)
		ds.comps = comps
		for _, c := range comps {
			ds.compsByApp[c.AppID] = append(ds.compsByApp[c.AppID], c)
		}
	}
}

func policySeverityLevel(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}

func isHexDigest(s string) bool {
	if len(s) < 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func classifyContainerImageSpec(specRef, resolvedRef string) (isLatest bool, unpinned bool) {
	ref := strings.TrimSpace(specRef)
	if ref == "" {
		ref = strings.TrimSpace(resolvedRef)
	}
	low := strings.ToLower(ref)
	for _, pref := range []string{"docker-pullable://", "docker://", "containerd://", "cri-o://"} {
		if strings.HasPrefix(low, pref) {
			ref = strings.TrimSpace(ref[len(pref):])
			break
		}
	}
	if ref == "" {
		return false, false
	}
	lowRef := strings.ToLower(ref)
	if idx := strings.Index(lowRef, "@sha256:"); idx > 0 && isHexDigest(strings.TrimSpace(ref[idx+len("@sha256:"):])) {
		return false, false
	}
	tail := ref
	if lastSlash := strings.LastIndex(ref, "/"); lastSlash >= 0 {
		tail = ref[lastSlash+1:]
	}
	colonIdx := strings.LastIndex(tail, ":")
	if colonIdx < 0 {
		return true, true
	}
	tag := strings.ToLower(strings.TrimSpace(tail[colonIdx+1:]))
	if tag == "" || tag == "latest" || tag == "main" || tag == "master" || tag == "dev" || tag == "edge" || tag == "nightly" {
		return true, true
	}
	return false, true
}
