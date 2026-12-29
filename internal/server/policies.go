package server

import (
	"context"
	"fmt"
	"os"
	"path"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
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

	lic, _ := s.GetLicenseSummary(ctx, "high")
	if lic != nil && acc.IsTeamScoped() {
		lic, _ = s.FilterLicensesForAccess(ctx, lic, acc)
	}
	ds.licSummary = lic

	posture, _ := s.GetPostureSummary(ctx, "", appFilter)
	if posture != nil {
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

	cbom, _ := s.GetCBOMReport(ctx, acc)
	ds.cbom = cbom
	if cbom != nil {
		for _, lib := range cbom.CryptoLibraries {
			ds.cryptoLibsByApp[lib.AppID] = append(ds.cryptoLibsByApp[lib.AppID], lib)
		}
	}

	ai, _ := s.GetAIRadar(ctx, acc)
	ds.aiRadar = ai
	if ai != nil {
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

	return ds, nil
}

// EvaluatePolicies runs declarative runtime governance rules against live discovered inventory.
func (s *Store) EvaluatePolicies(ctx context.Context, rules []PolicyRule, source, appFilter, failOn string) (*PolicyEvaluationReport, error) {
	return s.EvaluatePoliciesForAccess(ctx, rules, source, appFilter, failOn, AccessContext{})
}

// EvaluatePoliciesForAccess runs declarative runtime governance rules strictly scoped to acc.
func (s *Store) EvaluatePoliciesForAccess(ctx context.Context, rules []PolicyRule, source, appFilter, failOn string, acc AccessContext) (*PolicyEvaluationReport, error) {
	if len(rules) == 0 {
		rules = DefaultPolicyRules()
	}
	failOn = strings.ToLower(strings.TrimSpace(failOn))
	if failOn == "" {
		failOn = "high"
	}

	needComps := false
	for _, r := range rules {
		if r.Enabled && r.Match != nil && (r.Match.ComponentMatch != "" || len(r.Match.LicenseIn) > 0 || r.Match.RequireLoaded) {
			needComps = true
			break
		}
	}

	ds, err := s.loadPolicyEvalDataset(ctx, acc, appFilter, needComps)
	if err != nil {
		return nil, err
	}

	matchesApp := func(aid string) bool {
		return appFilter == "" || strings.EqualFold(aid, appFilter)
	}
	matchesRuleScope := func(aid, env string, rule PolicyRule) bool {
		if !matchesApp(aid) {
			return false
		}
		a, hasApp := ds.appByID[aid]
		effEnv := rule.Environment
		effCrit := rule.Criticality
		if rule.Match != nil {
			if rule.Match.Environment != "" {
				effEnv = rule.Match.Environment
			}
			if rule.Match.Criticality != "" {
				effCrit = rule.Match.Criticality
			}
		}
		if effEnv != "" && !strings.EqualFold(env, effEnv) {
			return false
		}
		if effCrit != "" && (!hasApp || !strings.EqualFold(a.Criticality, effCrit)) {
			return false
		}
		if rule.Match != nil && hasApp {
			if rule.Match.BusinessUnit != "" && !strings.EqualFold(a.BusinessUnit, rule.Match.BusinessUnit) {
				return false
			}
			if rule.Match.Team != "" && !strings.EqualFold(a.Team, rule.Match.Team) {
				return false
			}
			if rule.Match.Platform != "" && !appHasPlatform(a, ds.procsByApp[aid], rule.Match.Platform) {
				return false
			}
		}
		return true
	}

	report := &PolicyEvaluationReport{
		OverallStatus:   "PASS",
		FailOnThreshold: failOn,
		PolicySource:    source,
		EvaluatedAt:     time.Now().UTC().Format(time.RFC3339),
		Results:         make([]PolicyRuleResult, 0, len(rules)),
	}

	sevLevel := func(sev string) int {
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
	threshold := sevLevel(failOn)

	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		report.TotalRules++
		res := PolicyRuleResult{
			Rule:       rule,
			Status:     "PASS",
			Violations: []PolicyViolation{},
		}

		switch rule.Type {
		case "no_kev_exposed":
			seen := map[string]bool{}
			for _, v := range ds.vulns {
				if !v.IsKEV {
					continue
				}
				for _, br := range v.BlastRadius {
					if !matchesRuleScope(br.AppID, br.Environment, rule) {
						continue
					}
					if st, ok := ds.activeVEX[v.ID+"|"+br.AppID]; ok && st.IsSuppressing() {
						continue
					}
					expNorm := strings.ToLower(strings.TrimSpace(br.Exposure))
					if expNorm == "local-only" || expNorm == "loopback" || expNorm == "none" {
						continue
					}
					k := br.AppID + "|" + v.ID
					if seen[k] {
						continue
					}
					seen[k] = true
					fix := br.FixedVersion
					if fix == "" {
						fix = "latest patched release"
					}
					expLabel := strings.TrimSuffix(firstNonEmpty(br.Exposure, "network"), "-exposed") + "-exposed"
					res.Violations = append(res.Violations, PolicyViolation{
						RuleID:      rule.ID,
						RuleName:    rule.Name,
						Severity:    rule.Severity,
						AppID:       br.AppID,
						AppName:     br.AppName,
						Environment: br.Environment,
						Team:        br.Team,
						Target:      fmt.Sprintf("%s (%s %s)", br.Hostname, br.PackageName, br.InstalledVersion),
						Message:     fmt.Sprintf("Actively exploited %s on %s workload", v.ID, expLabel),
						Remediation: firstNonEmpty(rule.Remediation, fmt.Sprintf("Upgrade %s to %s immediately", br.PackageName, fix)),
					})
				}
			}

		case "no_prod_eol":
			seen := map[string]bool{}
			for _, p := range ds.procs {
				if !matchesRuleScope(p.AppID, p.Environment, rule) {
					continue
				}
				if p.EOLStatus != "eol" {
					continue
				}
				k := p.AppID + "|" + p.Runtime + "|" + p.RuntimeVersion
				if seen[k] {
					continue
				}
				seen[k] = true
				res.Violations = append(res.Violations, PolicyViolation{
					RuleID:      rule.ID,
					RuleName:    rule.Name,
					Severity:    rule.Severity,
					AppID:       p.AppID,
					AppName:     p.AppName,
					Environment: p.Environment,
					Team:        p.Team,
					Target:      fmt.Sprintf("%s · %s %s (%s)", p.Hostname, p.Runtime, p.RuntimeVersion, p.ServedDir),
					Message:     fmt.Sprintf("Runtime %s %s reached End-of-Life on %s", p.Runtime, p.RuntimeVersion, p.EOLDate),
					Remediation: firstNonEmpty(rule.Remediation, fmt.Sprintf("Upgrade %s to supported cycle %s", p.Runtime, firstNonEmpty(p.LatestCycle, "current LTS"))),
				})
			}

		case "no_expiring_tls":
			limit := rule.MaxDays
			if rule.Match != nil && rule.Match.MaxTLSDays > 0 {
				limit = rule.Match.MaxTLSDays
			}
			if limit <= 0 {
				limit = 14
			}
			for _, c := range ds.certs {
				if !matchesRuleScope(c.AppID, c.Environment, rule) {
					continue
				}
				if c.IsExpired || c.DaysUntilExpiry <= limit {
					msg := fmt.Sprintf("Certificate %s expires in %d day(s) (%s)", c.SubjectCN, c.DaysUntilExpiry, c.NotAfter)
					if c.IsExpired {
						msg = fmt.Sprintf("Certificate %s EXPIRED %d day(s) ago (%s)", c.SubjectCN, -c.DaysUntilExpiry, c.NotAfter)
					}
					res.Violations = append(res.Violations, PolicyViolation{
						RuleID:      rule.ID,
						RuleName:    rule.Name,
						Severity:    rule.Severity,
						AppID:       c.AppID,
						AppName:     c.AppName,
						Environment: c.Environment,
						Team:        firstNonEmpty(c.Team, ds.appByID[c.AppID].Team),
						Target:      fmt.Sprintf("%s:%d (%s)", c.Hostname, c.Port, c.SubjectCN),
						Message:     msg,
						Remediation: firstNonEmpty(rule.Remediation, "Renew X.509 certificate and reload TLS terminator"),
					})
				}
			}

		case "no_high_risk_license":
			if ds.licSummary != nil {
				for _, f := range ds.licSummary.Findings {
					if f.Risk != "high" || !matchesRuleScope(f.AppID, f.Environment, rule) {
						continue
					}
					res.Violations = append(res.Violations, PolicyViolation{
						RuleID:      rule.ID,
						RuleName:    rule.Name,
						Severity:    rule.Severity,
						AppID:       f.AppID,
						AppName:     f.AppName,
						Environment: f.Environment,
						Team:        f.Team,
						Target:      fmt.Sprintf("%s@%s (%s)", f.PackageName, f.Version, f.Ecosystem),
						Message:     fmt.Sprintf("High-risk license %s — %s", f.License, f.Reason),
						Remediation: firstNonEmpty(rule.Remediation, "Replace with permissive alternative (MIT/Apache-2.0) or record commercial license approval"),
					})
				}
			}

		case "no_shadow_procs":
			for _, p := range ds.procs {
				if !matchesRuleScope(p.AppID, p.Environment, rule) || !p.IsUnmapped {
					continue
				}
				res.Violations = append(res.Violations, PolicyViolation{
					RuleID:      rule.ID,
					RuleName:    rule.Name,
					Severity:    rule.Severity,
					AppID:       p.AppID,
					AppName:     p.AppName,
					Environment: p.Environment,
					Team:        p.Team,
					Target:      fmt.Sprintf("%s PID %d (%s)", p.Hostname, p.PID, p.ServedDir),
					Message:     fmt.Sprintf("Unmapped shadow process %s (%s %s) matched no app_mappings rule", p.Name, p.Runtime, p.RuntimeVersion),
					Remediation: firstNonEmpty(rule.Remediation, "Assign owner in agent.yaml app_mappings or decommission forgotten workload"),
				})
			}

		case "require_provenance":
			seen := map[string]bool{}
			appHasProv := map[string]bool{}
			for _, p := range ds.procs {
				if p.GitRepo != "" || p.GitCommit != "" {
					appHasProv[p.AppID] = true
				}
			}
			for _, p := range ds.procs {
				if !matchesRuleScope(p.AppID, p.Environment, rule) {
					continue
				}
				if appHasProv[p.AppID] || seen[p.AppID] {
					continue
				}
				seen[p.AppID] = true
				res.Violations = append(res.Violations, PolicyViolation{
					RuleID:      rule.ID,
					RuleName:    rule.Name,
					Severity:    rule.Severity,
					AppID:       p.AppID,
					AppName:     p.AppName,
					Environment: p.Environment,
					Team:        p.Team,
					Target:      fmt.Sprintf("%s (%s)", p.Hostname, p.ServedDir),
					Message:     "No Git repository or commit SHA provenance found on live workload",
					Remediation: firstNonEmpty(rule.Remediation, "Embed git.properties / package.json repository / OCI source labels during CI build"),
				})
			}

		case "no_critical_posture":
			if ds.postureAll != nil {
				for _, f := range ds.postureAll.Findings {
					if !strings.EqualFold(f.Severity, "CRITICAL") {
						continue
					}
					if !matchesRuleScope(f.AppID, f.Environment, rule) {
						continue
					}
					res.Violations = append(res.Violations, PolicyViolation{
						RuleID:      rule.ID,
						RuleName:    rule.Name,
						Severity:    rule.Severity,
						AppID:       f.AppID,
						AppName:     f.AppName,
						Environment: f.Environment,
						Team:        f.Team,
						Target:      fmt.Sprintf("%s PID %d (%s)", f.Hostname, f.PID, f.CheckID),
						Message:     f.Title,
						Remediation: firstNonEmpty(rule.Remediation, f.Remediation),
					})
				}
			}

		case "no_mutable_container_tags":
			seen := map[string]bool{}
			for _, p := range ds.procs {
				if !matchesRuleScope(p.AppID, p.Environment, rule) {
					continue
				}
				ref := firstNonEmpty(p.ImageSpec, p.ImageRef)
				if ref == "" {
					continue
				}
				isLatest, unpinned := classifyContainerImageSpec(p.ImageSpec, p.ImageRef)
				if !isLatest && !unpinned {
					continue
				}
				k := p.AppID + "|" + ref
				if seen[k] {
					continue
				}
				seen[k] = true
				msg := fmt.Sprintf("Container image %q is not pinned to an immutable @sha256 digest", ref)
				if isLatest {
					msg = fmt.Sprintf("Container uses mutable :latest / untagged image %q", ref)
				}
				res.Violations = append(res.Violations, PolicyViolation{
					RuleID:      rule.ID,
					RuleName:    rule.Name,
					Severity:    rule.Severity,
					AppID:       p.AppID,
					AppName:     p.AppName,
					Environment: p.Environment,
					Team:        p.Team,
					Target:      fmt.Sprintf("%s · %s", p.Hostname, ref),
					Message:     msg,
					Remediation: firstNonEmpty(rule.Remediation, "Pin container image to an immutable @sha256 digest and verify Cosign signatures in CI/CD"),
				})
			}

		case "no_weak_crypto":
			seen := map[string]bool{}
			for _, c := range ds.certs {
				if !matchesRuleScope(c.AppID, c.Environment, rule) {
					continue
				}
				qs := c.QuantumStatus
				if qs == "" {
					qs = classifyServerQuantumStatus(c.PublicKeyAlgo, c.KeySizeBits, c.SignatureAlgo, c.WeakAlgo, c.TLSVersion)
				}
				if qs != "weak_classic" && !c.WeakAlgo && !isServerWeakTLSVersion(c.TLSVersion) {
					continue
				}
				k := fmt.Sprintf("cert|%s|%s|%d", c.AppID, c.SubjectCN, c.Port)
				if seen[k] {
					continue
				}
				seen[k] = true
				var parts []string
				pub := strings.TrimSpace(c.PublicKeyAlgo)
				if pub != "" && c.KeySizeBits > 0 {
					parts = append(parts, fmt.Sprintf("%s-%d", pub, c.KeySizeBits))
				} else if pub != "" {
					parts = append(parts, pub)
				}
				if sig := strings.TrimSpace(c.SignatureAlgo); sig != "" {
					parts = append(parts, sig)
				}
				if tv := strings.TrimSpace(c.TLSVersion); tv != "" {
					parts = append(parts, tv)
				}
				detail := strings.Join(parts, " · ")
				if detail == "" {
					detail = "weak_classic"
				}
				res.Violations = append(res.Violations, PolicyViolation{
					RuleID:      rule.ID,
					RuleName:    rule.Name,
					Severity:    rule.Severity,
					AppID:       c.AppID,
					AppName:     c.AppName,
					Environment: c.Environment,
					Team:        firstNonEmpty(c.Team, ds.appByID[c.AppID].Team),
					Target:      fmt.Sprintf("%s:%d (%s)", c.Hostname, c.Port, c.SubjectCN),
					Message:     fmt.Sprintf("Weak classical cryptography detected (%s)", detail),
					Remediation: firstNonEmpty(rule.Remediation, "Re-issue with ECDSA P-256/P-384 or RSA >= 2048 + SHA-256 and disable TLS 1.0/1.1"),
				})
			}
			if ds.cbom != nil {
				for _, lib := range ds.cbom.CryptoLibraries {
					if lib.QuantumStatus != "weak_classic" || !matchesRuleScope(lib.AppID, lib.Environment, rule) {
						continue
					}
					k := fmt.Sprintf("lib|%s|%s|%s", lib.AppID, lib.Name, lib.Version)
					if seen[k] {
						continue
					}
					seen[k] = true
					res.Violations = append(res.Violations, PolicyViolation{
						RuleID:      rule.ID,
						RuleName:    rule.Name,
						Severity:    rule.Severity,
						AppID:       lib.AppID,
						AppName:     lib.AppName,
						Environment: lib.Environment,
						Team:        lib.Team,
						Target:      fmt.Sprintf("%s@%s (%s)", lib.Name, lib.Version, lib.Hostname),
						Message:     fmt.Sprintf("EOL/weak cryptographic library %s %s detected", lib.Name, lib.Version),
						Remediation: firstNonEmpty(rule.Remediation, "Upgrade cryptographic library to a modern FIPS/PQC-capable version"),
					})
				}
			}

		case "no_exposed_mcp_servers":
			seen := map[string]bool{}
			if ds.postureAll != nil {
				for _, f := range ds.postureAll.Findings {
					if f.CheckID != "mcp-server-exposed" || !matchesRuleScope(f.AppID, f.Environment, rule) {
						continue
					}
					k := fmt.Sprintf("%s|%s|%d", f.AppID, f.HostID, f.PID)
					if seen[k] {
						continue
					}
					seen[k] = true
					res.Violations = append(res.Violations, PolicyViolation{
						RuleID:      rule.ID,
						RuleName:    rule.Name,
						Severity:    rule.Severity,
						AppID:       f.AppID,
						AppName:     f.AppName,
						Environment: f.Environment,
						Team:        f.Team,
						Target:      fmt.Sprintf("%s PID %d (%s)", f.Hostname, f.PID, f.ProcessName),
						Message:     f.Title,
						Remediation: firstNonEmpty(rule.Remediation, f.Remediation),
					})
				}
			}
			if ds.aiRadar != nil {
				for _, m := range ds.aiRadar.MCPServers {
					if m.DetectionSource != "live_process" && m.DetectionSource != "both" {
						continue
					}
					if m.Exposure != "internet-exposed" && m.Exposure != "network-exposed" {
						continue
					}
					if !matchesRuleScope(m.AppID, m.Environment, rule) {
						continue
					}
					// Deduplicate against posture findings for the same app+host
					already := false
					for sk := range seen {
						if strings.HasPrefix(sk, m.AppID+"|"+m.HostID+"|") {
							already = true
							break
						}
					}
					if already {
						continue
					}
					k := m.AppID + "|" + m.HostID + "|mcp"
					if seen[k] {
						continue
					}
					seen[k] = true
					res.Violations = append(res.Violations, PolicyViolation{
						RuleID:      rule.ID,
						RuleName:    rule.Name,
						Severity:    rule.Severity,
						AppID:       m.AppID,
						AppName:     m.AppName,
						Environment: m.Environment,
						Team:        m.Team,
						Target:      fmt.Sprintf("%s (%s)", firstNonEmpty(m.Hostname, m.AppName), firstNonEmpty(m.ProcessName, m.Framework, "mcp-server")),
						Message:     fmt.Sprintf("Live MCP server exposed on %s interface", m.Exposure),
						Remediation: firstNonEmpty(rule.Remediation, "Switch MCP server to stdio transport or bind strictly to 127.0.0.1 behind an authenticated gateway"),
					})
				}
			}

		case "custom_predicate":
			if rule.Match != nil {
				res.Violations = evaluatePredicateMatch(rule, rule.Match, ds, appFilter)
			}
		}

		res.ViolationCount = len(res.Violations)
		if res.ViolationCount > 0 {
			res.Status = "FAIL"
			report.FailedRules++
			report.TotalViolations += res.ViolationCount
			if sevLevel(rule.Severity) >= threshold {
				report.OverallStatus = "FAIL"
			}
		} else {
			report.PassedRules++
		}
		report.Results = append(report.Results, res)
	}

	return report, nil
}

// evaluatePredicateMatch evaluates a composable AND-ed PolicyMatch against ds.
// Used by both `type: custom_predicate` policy rules and custom YAML compliance controls.
func evaluatePredicateMatch(rule PolicyRule, m *PolicyMatch, ds *policyEvalDataset, appFilter string) []PolicyViolation {
	if m == nil || ds == nil {
		return nil
	}
	effEnv := firstNonEmpty(m.Environment, rule.Environment)
	effCrit := firstNonEmpty(m.Criticality, rule.Criticality)

	hasScope := effEnv != "" || effCrit != "" || m.BusinessUnit != "" || m.Team != "" || m.Platform != "" || len(m.ExposureIn) > 0
	hasCond := m.Runtime != "" || m.RuntimeVersionLT != "" || m.ComponentMatch != "" ||
		len(m.LicenseIn) > 0 || len(m.PostureCheckIn) > 0 || m.MaxTLSDays > 0 ||
		m.WeakCrypto || m.QuantumVulnerable || m.AISDKDetected || m.MCPServerDetected ||
		m.MinCVSS > 0 || m.RequireSignedImage || m.RequireLoaded
	if !hasScope && !hasCond {
		return nil
	}

	var violations []PolicyViolation
	for _, a := range ds.apps {
		if appFilter != "" && !strings.EqualFold(a.ID, appFilter) {
			continue
		}
		if effEnv != "" && !strings.EqualFold(a.Environment, effEnv) {
			continue
		}
		if effCrit != "" && !strings.EqualFold(a.Criticality, effCrit) {
			continue
		}
		if m.BusinessUnit != "" && !strings.EqualFold(a.BusinessUnit, m.BusinessUnit) {
			continue
		}
		if m.Team != "" && !strings.EqualFold(a.Team, m.Team) {
			continue
		}
		procs := ds.procsByApp[a.ID]
		if m.Platform != "" && !appHasPlatform(a, procs, m.Platform) {
			continue
		}
		if len(m.ExposureIn) > 0 && !appMatchesExposure(a, procs, ds.mcpByApp[a.ID], m.ExposureIn) {
			continue
		}

		allMatched := true
		var targets []string
		var reasons []string
		addHit := func(tgt, rsn string) {
			if tgt != "" && !containsStr(targets, tgt) {
				targets = append(targets, tgt)
			}
			if rsn != "" && !containsStr(reasons, rsn) {
				reasons = append(reasons, rsn)
			}
		}

		// 1. Runtime / RuntimeVersionLT
		if m.Runtime != "" || m.RuntimeVersionLT != "" {
			matched := false
			for _, p := range procs {
				if m.Runtime != "" && !strings.EqualFold(p.Runtime, m.Runtime) {
					continue
				}
				if m.RuntimeVersionLT != "" {
					if p.RuntimeVersion == "" || compareNumericVersions(p.RuntimeVersion, m.RuntimeVersionLT) >= 0 {
						continue
					}
				}
				if len(m.ExposureIn) > 0 && !exposureMatchesAny(effectiveProcessExposure(p, a), m.ExposureIn) {
					continue
				}
				matched = true
				addHit(fmt.Sprintf("%s · %s %s", p.Hostname, p.Runtime, p.RuntimeVersion),
					fmt.Sprintf("Runtime %s %s matched predicate", p.Runtime, p.RuntimeVersion))
				break
			}
			if !matched {
				allMatched = false
			}
		}

		// 2. ComponentMatch / LicenseIn
		if allMatched && (m.ComponentMatch != "" || len(m.LicenseIn) > 0) {
			matched := false
			for _, c := range ds.compsByApp[a.ID] {
				if m.ComponentMatch != "" && !componentMatchesPattern(c, m.ComponentMatch) {
					continue
				}
				if len(m.LicenseIn) > 0 && !licenseMatchesAny(c.License, m.LicenseIn) {
					continue
				}
				if m.RequireLoaded && !c.LoadedInMemory {
					continue
				}
				matched = true
				desc := fmt.Sprintf("Component %s@%s matched", c.Name, c.Version)
				if len(m.LicenseIn) > 0 {
					desc = fmt.Sprintf("Component %s@%s carries license %s", c.Name, c.Version, c.License)
				}
				addHit(fmt.Sprintf("%s@%s", c.Name, c.Version), desc)
				break
			}
			if !matched {
				allMatched = false
			}
		}

		// 3. PostureCheckIn
		if allMatched && len(m.PostureCheckIn) > 0 {
			matched := false
			for _, f := range ds.postureByApp[a.ID] {
				if stringMatchesAnyCI(f.CheckID, m.PostureCheckIn) {
					matched = true
					addHit(fmt.Sprintf("%s (%s)", f.Hostname, f.CheckID), f.Title)
					break
				}
			}
			if !matched {
				allMatched = false
			}
		}

		// 4. MaxTLSDays
		if allMatched && m.MaxTLSDays > 0 {
			matched := false
			for _, c := range ds.certsByApp[a.ID] {
				if c.IsExpired || c.DaysUntilExpiry <= m.MaxTLSDays {
					matched = true
					addHit(fmt.Sprintf("%s:%d (%s)", c.Hostname, c.Port, c.SubjectCN),
						fmt.Sprintf("TLS cert %s expires in %d day(s) (threshold <= %d)", c.SubjectCN, c.DaysUntilExpiry, m.MaxTLSDays))
					break
				}
			}
			if !matched {
				allMatched = false
			}
		}

		// 5. WeakCrypto
		if allMatched && m.WeakCrypto {
			matched := false
			for _, c := range ds.certsByApp[a.ID] {
				qs := c.QuantumStatus
				if qs == "" {
					qs = classifyServerQuantumStatus(c.PublicKeyAlgo, c.KeySizeBits, c.SignatureAlgo, c.WeakAlgo, c.TLSVersion)
				}
				if qs == "weak_classic" || c.WeakAlgo || isServerWeakTLSVersion(c.TLSVersion) {
					matched = true
					addHit(fmt.Sprintf("%s:%d (%s)", c.Hostname, c.Port, c.SubjectCN),
						fmt.Sprintf("Weak classical crypto on %s (%s-%d %s)", c.SubjectCN, c.PublicKeyAlgo, c.KeySizeBits, c.TLSVersion))
					break
				}
			}
			if !matched {
				for _, lib := range ds.cryptoLibsByApp[a.ID] {
					if lib.QuantumStatus == "weak_classic" {
						matched = true
						addHit(fmt.Sprintf("%s@%s", lib.Name, lib.Version),
							fmt.Sprintf("Weak/EOL crypto library %s %s", lib.Name, lib.Version))
						break
					}
				}
			}
			if !matched {
				allMatched = false
			}
		}

		// 6. QuantumVulnerable
		if allMatched && m.QuantumVulnerable {
			matched := false
			for _, c := range ds.certsByApp[a.ID] {
				qs := c.QuantumStatus
				if qs == "" {
					qs = classifyServerQuantumStatus(c.PublicKeyAlgo, c.KeySizeBits, c.SignatureAlgo, c.WeakAlgo, c.TLSVersion)
				}
				if qs == "quantum_vulnerable" || qs == "weak_classic" {
					matched = true
					addHit(fmt.Sprintf("%s:%d (%s)", c.Hostname, c.Port, c.SubjectCN),
						fmt.Sprintf("Quantum-vulnerable crypto on %s (%s-%d)", c.SubjectCN, c.PublicKeyAlgo, c.KeySizeBits))
					break
				}
			}
			if !matched {
				for _, lib := range ds.cryptoLibsByApp[a.ID] {
					if lib.QuantumStatus == "quantum_vulnerable" || lib.QuantumStatus == "weak_classic" {
						matched = true
						addHit(fmt.Sprintf("%s@%s", lib.Name, lib.Version),
							fmt.Sprintf("Quantum-vulnerable crypto library %s %s", lib.Name, lib.Version))
						break
					}
				}
			}
			if !matched {
				allMatched = false
			}
		}

		// 7. AISDKDetected
		if allMatched && m.AISDKDetected {
			if w, ok := ds.saasByApp[a.ID]; ok {
				addHit(fmt.Sprintf("%s (%s)", a.Name, w.PrimaryProvider),
					fmt.Sprintf("SaaS LLM / AI SDK detected (%s)", strings.Join(w.Providers, ", ")))
			} else {
				allMatched = false
			}
		}

		// 8. MCPServerDetected
		if allMatched && m.MCPServerDetected {
			matched := false
			for _, srv := range ds.mcpByApp[a.ID] {
				if len(m.ExposureIn) > 0 && !exposureMatchesAny(srv.Exposure, m.ExposureIn) {
					continue
				}
				matched = true
				addHit(fmt.Sprintf("%s (%s)", firstNonEmpty(srv.Hostname, a.Name), firstNonEmpty(srv.ProcessName, srv.DetectionSource)),
					fmt.Sprintf("MCP server detected (%s, exposure=%s)", srv.DetectionSource, srv.Exposure))
				break
			}
			if !matched {
				allMatched = false
			}
		}

		// 9. MinCVSS
		if allMatched && m.MinCVSS > 0 {
			matched := false
			for _, v := range ds.vulns {
				if v.CVSSScore < m.MinCVSS || v.IsSuppressed {
					continue
				}
				for _, br := range v.BlastRadius {
					if br.AppID != a.ID {
						continue
					}
					if st, ok := ds.activeVEX[v.ID+"|"+br.AppID]; ok && st.IsSuppressing() {
						continue
					}
					if m.RequireLoaded && !br.LoadedInMemory {
						continue
					}
					if len(m.ExposureIn) > 0 && !exposureMatchesAny(br.Exposure, m.ExposureIn) {
						continue
					}
					matched = true
					addHit(fmt.Sprintf("%s (%s@%s)", v.ID, br.PackageName, br.InstalledVersion),
						fmt.Sprintf("Vulnerability %s (CVSS %.1f >= %.1f)", v.ID, v.CVSSScore, m.MinCVSS))
					break
				}
				if matched {
					break
				}
			}
			if !matched {
				allMatched = false
			}
		}

		// 10. RequireSignedImage
		if allMatched && m.RequireSignedImage {
			matched := false
			for _, p := range procs {
				ref := firstNonEmpty(p.ImageSpec, p.ImageRef)
				if ref == "" {
					continue
				}
				if p.ImageSigned == nil || !*p.ImageSigned {
					matched = true
					addHit(fmt.Sprintf("%s · %s", p.Hostname, ref),
						fmt.Sprintf("Container image %q lacks verified signature", ref))
					break
				}
			}
			if !matched {
				allMatched = false
			}
		}

		// 11. Standalone RequireLoaded
		if allMatched && m.RequireLoaded && m.ComponentMatch == "" && len(m.LicenseIn) == 0 && m.MinCVSS == 0 {
			matched := false
			for _, c := range ds.compsByApp[a.ID] {
				if c.LoadedInMemory {
					matched = true
					addHit(fmt.Sprintf("%s@%s", c.Name, c.Version), "Loaded-in-memory library matched")
					break
				}
			}
			if !matched {
				allMatched = false
			}
		}

		if !allMatched {
			continue
		}
		target := a.Name
		if len(targets) > 0 {
			target = strings.Join(targets, " | ")
		}
		msg := rule.Description
		if len(reasons) > 0 {
			msg = strings.Join(reasons, "; ")
		}
		if msg == "" {
			msg = fmt.Sprintf("Application %s matched custom predicate policy %s", a.Name, rule.ID)
		}
		violations = append(violations, PolicyViolation{
			RuleID:      rule.ID,
			RuleName:    rule.Name,
			Severity:    rule.Severity,
			AppID:       a.ID,
			AppName:     a.Name,
			Environment: a.Environment,
			Team:        a.Team,
			Target:      target,
			Message:     msg,
			Remediation: firstNonEmpty(rule.Remediation, rule.Description, "Remediate custom policy violation"),
		})
	}
	return violations
}

func appHasPlatform(a AppSummary, procs []ProcessView, want string) bool {
	for _, pl := range a.Platforms {
		if strings.EqualFold(pl, want) {
			return true
		}
	}
	for _, p := range procs {
		if strings.EqualFold(p.Platform, want) {
			return true
		}
	}
	return false
}

func effectiveProcessExposure(p ProcessView, a AppSummary) string {
	if a.Tags != nil && strings.EqualFold(a.Tags["internet-facing"], "true") {
		return "internet"
	}
	return p.Exposure
}

func appMatchesExposure(a AppSummary, procs []ProcessView, mcps []AIMCPServerView, allowed []string) bool {
	if a.Tags != nil && strings.EqualFold(a.Tags["internet-facing"], "true") && exposureMatchesAny("internet", allowed) {
		return true
	}
	for _, p := range procs {
		if exposureMatchesAny(p.Exposure, allowed) {
			return true
		}
	}
	for _, m := range mcps {
		if exposureMatchesAny(m.Exposure, allowed) {
			return true
		}
	}
	return false
}

func normalizePolicyExposure(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "internet", "internet-exposed":
		return "internet"
	case "network", "network-exposed":
		return "network"
	case "loopback", "local-only", "local":
		return "loopback"
	case "none", "":
		return "none"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func exposureMatchesAny(actual string, allowed []string) bool {
	norm := normalizePolicyExposure(actual)
	for _, want := range allowed {
		if norm == normalizePolicyExposure(want) {
			return true
		}
	}
	return false
}

func componentMatchesPattern(c ComponentView, pattern string) bool {
	pat := strings.ToLower(strings.TrimSpace(pattern))
	if pat == "" {
		return true
	}
	name := strings.ToLower(c.Name)
	purl := strings.ToLower(c.PURL)
	if strings.ContainsAny(pat, "*?[") {
		if ok, _ := path.Match(pat, name); ok {
			return true
		}
		if ok, _ := path.Match(pat, purl); ok {
			return true
		}
		// Strip glob wildcards as fallback substring for nested PURL paths
		stripped := strings.Trim(pat, "*")
		if stripped != "" && !strings.ContainsAny(stripped, "*?[") {
			return strings.Contains(name, stripped) || strings.Contains(purl, stripped)
		}
		return false
	}
	return strings.Contains(name, pat) || strings.Contains(purl, pat)
}

func licenseMatchesAny(lic string, allowed []string) bool {
	norm := strings.ToUpper(strings.TrimSpace(lic))
	if norm == "" {
		return false
	}
	for _, want := range allowed {
		w := strings.ToUpper(strings.TrimSpace(want))
		if w == "" {
			continue
		}
		if norm == w || strings.HasPrefix(norm, w+"-") || strings.Contains(norm, w) {
			return true
		}
	}
	return false
}

func stringMatchesAnyCI(val string, allowed []string) bool {
	for _, w := range allowed {
		if strings.EqualFold(strings.TrimSpace(val), strings.TrimSpace(w)) {
			return true
		}
	}
	return false
}

// EvaluateCandidateSnapshot runs Karon's runtime governance rules against a pre-deploy CI candidate
// snapshot (e.g. from `karon-agent --scan-image`) without persisting it into production inventory.
func (s *Store) EvaluateCandidateSnapshot(ctx context.Context, rules []PolicyRule, source string, snap *model.Snapshot, failOn string) (*PolicyEvaluationReport, error) {
	if snap == nil {
		return nil, fmt.Errorf("snapshot is required")
	}
	if len(rules) == 0 {
		rules = DefaultPolicyRules()
	}
	failOn = strings.ToLower(strings.TrimSpace(failOn))
	if failOn == "" {
		failOn = "high"
	}
	appName := firstNonEmpty(snap.App.Name, snap.Host.Hostname, "candidate-image")
	env := firstNonEmpty(snap.App.Environment, "prod")
	appID := makeAppID(appName, env)
	now := time.Now().UTC()

	sevLevel := func(sev string) int {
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
	threshold := sevLevel(failOn)

	// Single batched query: load all known CISA KEV PURLs into a map once (O(1) SQL queries instead of O(N))
	type kevEntry struct{ id, fix string }
	kevByPURL := map[string][]kevEntry{}
	if len(snap.SBOM.Components) > 0 {
		if rows, err := s.query(ctx, `
			SELECT cv.purl, v.id, cv.fixed_version
			FROM component_vulnerabilities cv
			JOIN vulnerabilities v ON v.id = cv.vuln_id
			WHERE v.is_kev = 1 AND cv.purl != ''
		`); err == nil {
			for rows.Next() {
				var purl, vid, fix string
				if rows.Scan(&purl, &vid, &fix) == nil {
					kevByPURL[purl] = append(kevByPURL[purl], kevEntry{id: vid, fix: fix})
				}
			}
			rows.Close()
		}
	}

	kevHits := map[string]struct{ cve, pkg, ver, fix string }{}
	for _, c := range snap.SBOM.Components {
		if c.PURL == "" {
			continue
		}
		for _, k := range kevByPURL[c.PURL] {
			kevHits[k.id+"|"+c.PURL] = struct{ cve, pkg, ver, fix string }{k.id, c.Name, c.Version, k.fix}
		}
	}

	report := &PolicyEvaluationReport{
		OverallStatus:   "PASS",
		FailOnThreshold: failOn,
		PolicySource:    source + " (pre-deploy-ci-gate)",
		EvaluatedAt:     now.Format(time.RFC3339),
		Results:         make([]PolicyRuleResult, 0, len(rules)),
	}

	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		report.TotalRules++
		res := PolicyRuleResult{Rule: rule, Status: "PASS", Violations: []PolicyViolation{}}

		effEnv := rule.Environment
		if rule.Match != nil && rule.Match.Environment != "" {
			effEnv = rule.Match.Environment
		}
		if effEnv == "" || strings.EqualFold(env, effEnv) {
			switch rule.Type {
			case "no_kev_exposed":
				for _, hit := range kevHits {
					res.Violations = append(res.Violations, PolicyViolation{
						RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
						AppID: appID, AppName: appName, Environment: env, Team: snap.App.Team,
						Target:      fmt.Sprintf("%s@%s", hit.pkg, hit.ver),
						Message:     fmt.Sprintf("Candidate artifact contains actively exploited CISA KEV %s", hit.cve),
						Remediation: fmt.Sprintf("Upgrade %s to %s before deploying", hit.pkg, firstNonEmpty(hit.fix, "latest patched release")),
					})
				}
			case "no_prod_eol":
				for _, p := range snap.Processes {
					if eol := EvaluateRuntimeEOL(p.Runtime, p.RuntimeVersion, now); eol.Status == "eol" {
						res.Violations = append(res.Violations, PolicyViolation{
							RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
							AppID: appID, AppName: appName, Environment: env, Team: snap.App.Team,
							Target:      fmt.Sprintf("%s %s", p.Runtime, p.RuntimeVersion),
							Message:     fmt.Sprintf("Candidate image uses End-of-Life runtime %s %s (EOL %s)", p.Runtime, p.RuntimeVersion, eol.EOLDate),
							Remediation: fmt.Sprintf("Rebase container onto supported %s %s", p.Runtime, firstNonEmpty(eol.LatestCycle, "LTS")),
						})
					}
				}
			case "no_high_risk_license":
				for _, c := range snap.SBOM.Components {
					lic := c.PrimaryLicense()
					cls := ClassifyLicenseRisk(lic)
					if cls.Risk == "high" {
						res.Violations = append(res.Violations, PolicyViolation{
							RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
							AppID: appID, AppName: appName, Environment: env, Team: snap.App.Team,
							Target:      fmt.Sprintf("%s@%s", c.Name, c.Version),
							Message:     fmt.Sprintf("Candidate artifact introduces high-risk license %s (%s)", lic, cls.Reason),
							Remediation: "Replace with MIT/Apache-2.0 dependency or obtain legal sign-off",
						})
					}
				}
			case "no_critical_posture":
				for _, sf := range snap.SecurityFindings {
					if strings.EqualFold(sf.Severity, "CRITICAL") {
						res.Violations = append(res.Violations, PolicyViolation{
							RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
							AppID: appID, AppName: appName, Environment: env, Team: snap.App.Team,
							Target:      sf.CheckID,
							Message:     sf.Title,
							Remediation: sf.Remediation,
						})
					}
				}
			case "no_mutable_container_tags":
				for _, p := range snap.Processes {
					ref := firstNonEmpty(p.ImageSpec, p.ImageRef)
					if ref == "" {
						continue
					}
					isLatest, unpinned := classifyContainerImageSpec(p.ImageSpec, p.ImageRef)
					if !isLatest && !unpinned {
						continue
					}
					msg := fmt.Sprintf("Candidate image %q is not pinned to an immutable @sha256 digest", ref)
					if isLatest {
						msg = fmt.Sprintf("Candidate image %q uses a mutable :latest / untagged tag", ref)
					}
					res.Violations = append(res.Violations, PolicyViolation{
						RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
						AppID: appID, AppName: appName, Environment: env, Team: snap.App.Team,
						Target:      ref,
						Message:     msg,
						Remediation: "Pin image reference to @sha256 digest and sign with Cosign before deploying",
					})
				}
			case "no_weak_crypto":
				for _, tc := range snap.TLSCerts {
					qs := tc.QuantumStatus
					if qs == "" {
						qs = classifyServerQuantumStatus(tc.PublicKeyAlgo, tc.KeySizeBits, tc.SignatureAlgo, tc.WeakAlgo, tc.TLSVersion)
					}
					if qs == "weak_classic" || tc.WeakAlgo || isServerWeakTLSVersion(tc.TLSVersion) {
						res.Violations = append(res.Violations, PolicyViolation{
							RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
							AppID: appID, AppName: appName, Environment: env, Team: snap.App.Team,
							Target:      firstNonEmpty(tc.SubjectCN, tc.Source),
							Message:     fmt.Sprintf("Candidate artifact contains weak classical crypto (%s-%d %s)", tc.PublicKeyAlgo, tc.KeySizeBits, tc.TLSVersion),
							Remediation: "Replace weak keys/protocols with ECDSA P-256/RSA>=2048 and TLS 1.2/1.3",
						})
					}
				}
			case "no_exposed_mcp_servers":
				for _, sf := range snap.SecurityFindings {
					if sf.CheckID == "mcp-server-exposed" {
						res.Violations = append(res.Violations, PolicyViolation{
							RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
							AppID: appID, AppName: appName, Environment: env, Team: snap.App.Team,
							Target:      sf.CheckID,
							Message:     sf.Title,
							Remediation: sf.Remediation,
						})
					}
				}
			}
		}

		res.ViolationCount = len(res.Violations)
		if res.ViolationCount > 0 {
			res.Status = "FAIL"
			report.FailedRules++
			report.TotalViolations += res.ViolationCount
			if sevLevel(rule.Severity) >= threshold {
				report.OverallStatus = "FAIL"
			}
		} else {
			report.PassedRules++
		}
		report.Results = append(report.Results, res)
	}

	return report, nil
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
