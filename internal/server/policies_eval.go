package server

import (
	"context"
	"fmt"
	"path"
	"strings"
	"time"
)

type policyRuleEvalFunc func(rule PolicyRule, ds *policyEvalDataset, appFilter string) []PolicyViolation

var builtinPolicyRuleEvaluators = map[string]policyRuleEvalFunc{
	"no_kev_exposed":            evalPolicyNoKEVExposed,
	"no_prod_eol":               evalPolicyNoProdEOL,
	"no_expiring_tls":           evalPolicyNoExpiringTLS,
	"no_high_risk_license":      evalPolicyNoHighRiskLicense,
	"no_shadow_procs":           evalPolicyNoShadowProcs,
	"require_provenance":        evalPolicyRequireProvenance,
	"no_critical_posture":       evalPolicyNoCriticalPosture,
	"no_mutable_container_tags": evalPolicyNoMutableContainerTags,
	"no_weak_crypto":            evalPolicyNoWeakCrypto,
	"no_exposed_mcp_servers":    evalPolicyNoExposedMCPServers,
	"custom_predicate": func(rule PolicyRule, ds *policyEvalDataset, appFilter string) []PolicyViolation {
		if rule.Match == nil {
			return []PolicyViolation{}
		}
		return evaluatePredicateMatch(rule, rule.Match, ds, appFilter)
	},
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

	ds, err := s.loadPolicyEvalDataset(ctx, acc, appFilter, rulesNeedComponents(rules))
	if err != nil {
		return nil, err
	}

	report := &PolicyEvaluationReport{
		OverallStatus:   "PASS",
		FailOnThreshold: failOn,
		PolicySource:    source,
		EvaluatedAt:     time.Now().UTC().Format(time.RFC3339),
		Results:         make([]PolicyRuleResult, 0, len(rules)),
	}
	threshold := policySeverityLevel(failOn)

	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		report.TotalRules++
		violations := []PolicyViolation{}
		if fn, ok := builtinPolicyRuleEvaluators[rule.Type]; ok {
			if out := fn(rule, ds, appFilter); out != nil {
				violations = out
			}
		}
		appendPolicyRuleResult(report, rule, violations, threshold)
	}
	return report, nil
}

func rulesNeedComponents(rules []PolicyRule) bool {
	for _, r := range rules {
		if r.Enabled && r.Match != nil && (r.Match.ComponentMatch != "" || len(r.Match.LicenseIn) > 0 || r.Match.RequireLoaded) {
			return true
		}
	}
	return false
}

func appendPolicyRuleResult(report *PolicyEvaluationReport, rule PolicyRule, violations []PolicyViolation, threshold int) {
	res := PolicyRuleResult{
		Rule:           rule,
		Status:         "PASS",
		ViolationCount: len(violations),
		Violations:     violations,
	}
	if res.ViolationCount > 0 {
		res.Status = "FAIL"
		report.FailedRules++
		report.TotalViolations += res.ViolationCount
		if policySeverityLevel(rule.Severity) >= threshold {
			report.OverallStatus = "FAIL"
		}
	} else {
		report.PassedRules++
	}
	report.Results = append(report.Results, res)
}

func matchesRuleScope(ds *policyEvalDataset, appFilter, aid, env string, rule PolicyRule) bool {
	if appFilter != "" && !strings.EqualFold(aid, appFilter) {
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
	if rule.Match == nil || !hasApp {
		return true
	}
	if rule.Match.BusinessUnit != "" && !strings.EqualFold(a.BusinessUnit, rule.Match.BusinessUnit) {
		return false
	}
	if rule.Match.Team != "" && !strings.EqualFold(a.Team, rule.Match.Team) {
		return false
	}
	if rule.Match.Platform != "" && !appHasPlatform(a, ds.procsByApp[aid], rule.Match.Platform) {
		return false
	}
	return true
}

func evalPolicyNoKEVExposed(rule PolicyRule, ds *policyEvalDataset, appFilter string) []PolicyViolation {
	var out []PolicyViolation
	seen := map[string]bool{}
	for _, v := range ds.vulns {
		if !v.IsKEV {
			continue
		}
		for _, br := range v.BlastRadius {
			if !isExposedActiveKEVTarget(ds, appFilter, v.ID, br, rule, seen) {
				continue
			}
			seen[br.AppID+"|"+v.ID] = true
			fix := firstNonEmpty(br.FixedVersion, "latest patched release")
			expLabel := strings.TrimSuffix(firstNonEmpty(br.Exposure, "network"), "-exposed") + "-exposed"
			out = append(out, PolicyViolation{
				RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
				AppID: br.AppID, AppName: br.AppName, Environment: br.Environment, Team: br.Team,
				Target:      fmt.Sprintf("%s (%s %s)", br.Hostname, br.PackageName, br.InstalledVersion),
				Message:     fmt.Sprintf("Actively exploited %s on %s workload", v.ID, expLabel),
				Remediation: firstNonEmpty(rule.Remediation, fmt.Sprintf("Upgrade %s to %s immediately", br.PackageName, fix)),
			})
		}
	}
	return out
}

func isExposedActiveKEVTarget(ds *policyEvalDataset, appFilter, vulnID string, br VulnImpactTarget, rule PolicyRule, seen map[string]bool) bool {
	if !matchesRuleScope(ds, appFilter, br.AppID, br.Environment, rule) {
		return false
	}
	if st, ok := ds.activeVEX[vulnID+"|"+br.AppID]; ok && st.IsSuppressing() {
		return false
	}
	expNorm := strings.ToLower(strings.TrimSpace(br.Exposure))
	if expNorm == "local-only" || expNorm == "loopback" || expNorm == "none" {
		return false
	}
	return !seen[br.AppID+"|"+vulnID]
}

func evalPolicyNoProdEOL(rule PolicyRule, ds *policyEvalDataset, appFilter string) []PolicyViolation {
	var out []PolicyViolation
	seen := map[string]bool{}
	for _, p := range ds.procs {
		if !matchesRuleScope(ds, appFilter, p.AppID, p.Environment, rule) || p.EOLStatus != "eol" {
			continue
		}
		k := p.AppID + "|" + p.Runtime + "|" + p.RuntimeVersion
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, PolicyViolation{
			RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
			AppID: p.AppID, AppName: p.AppName, Environment: p.Environment, Team: p.Team,
			Target:      fmt.Sprintf("%s · %s %s (%s)", p.Hostname, p.Runtime, p.RuntimeVersion, p.ServedDir),
			Message:     fmt.Sprintf("Runtime %s %s reached End-of-Life on %s", p.Runtime, p.RuntimeVersion, p.EOLDate),
			Remediation: firstNonEmpty(rule.Remediation, fmt.Sprintf("Upgrade %s to supported cycle %s", p.Runtime, firstNonEmpty(p.LatestCycle, "current LTS"))),
		})
	}
	return out
}

func evalPolicyNoExpiringTLS(rule PolicyRule, ds *policyEvalDataset, appFilter string) []PolicyViolation {
	limit := rule.MaxDays
	if rule.Match != nil && rule.Match.MaxTLSDays > 0 {
		limit = rule.Match.MaxTLSDays
	}
	if limit <= 0 {
		limit = 14
	}
	var out []PolicyViolation
	for _, c := range ds.certs {
		if !matchesRuleScope(ds, appFilter, c.AppID, c.Environment, rule) {
			continue
		}
		if !c.IsExpired && c.DaysUntilExpiry > limit {
			continue
		}
		msg := fmt.Sprintf("Certificate %s expires in %d day(s) (%s)", c.SubjectCN, c.DaysUntilExpiry, c.NotAfter)
		if c.IsExpired {
			msg = fmt.Sprintf("Certificate %s EXPIRED %d day(s) ago (%s)", c.SubjectCN, -c.DaysUntilExpiry, c.NotAfter)
		}
		out = append(out, PolicyViolation{
			RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
			AppID: c.AppID, AppName: c.AppName, Environment: c.Environment,
			Team:        firstNonEmpty(c.Team, ds.appByID[c.AppID].Team),
			Target:      fmt.Sprintf("%s:%d (%s)", c.Hostname, c.Port, c.SubjectCN),
			Message:     msg,
			Remediation: firstNonEmpty(rule.Remediation, "Renew X.509 certificate and reload TLS terminator"),
		})
	}
	return out
}

func evalPolicyNoHighRiskLicense(rule PolicyRule, ds *policyEvalDataset, appFilter string) []PolicyViolation {
	if ds.licSummary == nil {
		return nil
	}
	var out []PolicyViolation
	for _, f := range ds.licSummary.Findings {
		if f.Risk != "high" || !matchesRuleScope(ds, appFilter, f.AppID, f.Environment, rule) {
			continue
		}
		out = append(out, PolicyViolation{
			RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
			AppID: f.AppID, AppName: f.AppName, Environment: f.Environment, Team: f.Team,
			Target:      fmt.Sprintf("%s@%s (%s)", f.PackageName, f.Version, f.Ecosystem),
			Message:     fmt.Sprintf("High-risk license %s — %s", f.License, f.Reason),
			Remediation: firstNonEmpty(rule.Remediation, "Replace with permissive alternative (MIT/Apache-2.0) or record commercial license approval"),
		})
	}
	return out
}

func evalPolicyNoShadowProcs(rule PolicyRule, ds *policyEvalDataset, appFilter string) []PolicyViolation {
	var out []PolicyViolation
	for _, p := range ds.procs {
		if !matchesRuleScope(ds, appFilter, p.AppID, p.Environment, rule) || !p.IsUnmapped {
			continue
		}
		out = append(out, PolicyViolation{
			RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
			AppID: p.AppID, AppName: p.AppName, Environment: p.Environment, Team: p.Team,
			Target:      fmt.Sprintf("%s PID %d (%s)", p.Hostname, p.PID, p.ServedDir),
			Message:     fmt.Sprintf("Unmapped shadow process %s (%s %s) matched no app_mappings rule", p.Name, p.Runtime, p.RuntimeVersion),
			Remediation: firstNonEmpty(rule.Remediation, "Assign owner in agent.yaml app_mappings or decommission forgotten workload"),
		})
	}
	return out
}

func evalPolicyRequireProvenance(rule PolicyRule, ds *policyEvalDataset, appFilter string) []PolicyViolation {
	appHasProv := map[string]bool{}
	for _, p := range ds.procs {
		if p.GitRepo != "" || p.GitCommit != "" {
			appHasProv[p.AppID] = true
		}
	}
	var out []PolicyViolation
	seen := map[string]bool{}
	for _, p := range ds.procs {
		if !matchesRuleScope(ds, appFilter, p.AppID, p.Environment, rule) || appHasProv[p.AppID] || seen[p.AppID] {
			continue
		}
		seen[p.AppID] = true
		out = append(out, PolicyViolation{
			RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
			AppID: p.AppID, AppName: p.AppName, Environment: p.Environment, Team: p.Team,
			Target:      fmt.Sprintf("%s (%s)", p.Hostname, p.ServedDir),
			Message:     "No Git repository or commit SHA provenance found on live workload",
			Remediation: firstNonEmpty(rule.Remediation, "Embed git.properties / package.json repository / OCI source labels during CI build"),
		})
	}
	return out
}

func evalPolicyNoCriticalPosture(rule PolicyRule, ds *policyEvalDataset, appFilter string) []PolicyViolation {
	if ds.postureAll == nil {
		return nil
	}
	var out []PolicyViolation
	for _, f := range ds.postureAll.Findings {
		if !strings.EqualFold(f.Severity, "CRITICAL") || !matchesRuleScope(ds, appFilter, f.AppID, f.Environment, rule) {
			continue
		}
		out = append(out, PolicyViolation{
			RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
			AppID: f.AppID, AppName: f.AppName, Environment: f.Environment, Team: f.Team,
			Target:      fmt.Sprintf("%s PID %d (%s)", f.Hostname, f.PID, f.CheckID),
			Message:     f.Title,
			Remediation: firstNonEmpty(rule.Remediation, f.Remediation),
		})
	}
	return out
}

func evalPolicyNoMutableContainerTags(rule PolicyRule, ds *policyEvalDataset, appFilter string) []PolicyViolation {
	var out []PolicyViolation
	seen := map[string]bool{}
	for _, p := range ds.procs {
		if !matchesRuleScope(ds, appFilter, p.AppID, p.Environment, rule) {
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
		out = append(out, PolicyViolation{
			RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
			AppID: p.AppID, AppName: p.AppName, Environment: p.Environment, Team: p.Team,
			Target:      fmt.Sprintf("%s · %s", p.Hostname, ref),
			Message:     msg,
			Remediation: firstNonEmpty(rule.Remediation, "Pin container image to an immutable @sha256 digest and verify Cosign signatures in CI/CD"),
		})
	}
	return out
}

func evalPolicyNoWeakCrypto(rule PolicyRule, ds *policyEvalDataset, appFilter string) []PolicyViolation {
	seen := map[string]bool{}
	out := evalWeakCryptoCerts(rule, ds, appFilter, seen)
	if ds.cbom != nil {
		out = append(out, evalWeakCryptoLibs(rule, ds, appFilter, seen)...)
	}
	return out
}

func evalWeakCryptoCerts(rule PolicyRule, ds *policyEvalDataset, appFilter string, seen map[string]bool) []PolicyViolation {
	var out []PolicyViolation
	for _, c := range ds.certs {
		if !matchesRuleScope(ds, appFilter, c.AppID, c.Environment, rule) || !isCertWeakClassic(c) {
			continue
		}
		k := fmt.Sprintf("cert|%s|%s|%d", c.AppID, c.SubjectCN, c.Port)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, PolicyViolation{
			RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
			AppID: c.AppID, AppName: c.AppName, Environment: c.Environment,
			Team:        firstNonEmpty(c.Team, ds.appByID[c.AppID].Team),
			Target:      fmt.Sprintf("%s:%d (%s)", c.Hostname, c.Port, c.SubjectCN),
			Message:     fmt.Sprintf("Weak classical cryptography detected (%s)", describeCertCrypto(c)),
			Remediation: firstNonEmpty(rule.Remediation, "Re-issue with ECDSA P-256/P-384 or RSA >= 2048 + SHA-256 and disable TLS 1.0/1.1"),
		})
	}
	return out
}

func isCertWeakClassic(c TLSCertView) bool {
	qs := c.QuantumStatus
	if qs == "" {
		qs = classifyServerQuantumStatus(c.PublicKeyAlgo, c.KeySizeBits, c.SignatureAlgo, c.WeakAlgo, c.TLSVersion)
	}
	return qs == "weak_classic" || c.WeakAlgo || isServerWeakTLSVersion(c.TLSVersion)
}

func describeCertCrypto(c TLSCertView) string {
	var parts []string
	if pub := strings.TrimSpace(c.PublicKeyAlgo); pub != "" {
		if c.KeySizeBits > 0 {
			parts = append(parts, fmt.Sprintf("%s-%d", pub, c.KeySizeBits))
		} else {
			parts = append(parts, pub)
		}
	}
	if sig := strings.TrimSpace(c.SignatureAlgo); sig != "" {
		parts = append(parts, sig)
	}
	if tv := strings.TrimSpace(c.TLSVersion); tv != "" {
		parts = append(parts, tv)
	}
	if len(parts) == 0 {
		return "weak_classic"
	}
	return strings.Join(parts, " · ")
}

func evalWeakCryptoLibs(rule PolicyRule, ds *policyEvalDataset, appFilter string, seen map[string]bool) []PolicyViolation {
	var out []PolicyViolation
	for _, lib := range ds.cbom.CryptoLibraries {
		if lib.QuantumStatus != "weak_classic" || !matchesRuleScope(ds, appFilter, lib.AppID, lib.Environment, rule) {
			continue
		}
		k := fmt.Sprintf("lib|%s|%s|%s", lib.AppID, lib.Name, lib.Version)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, PolicyViolation{
			RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
			AppID: lib.AppID, AppName: lib.AppName, Environment: lib.Environment, Team: lib.Team,
			Target:      fmt.Sprintf("%s@%s (%s)", lib.Name, lib.Version, lib.Hostname),
			Message:     fmt.Sprintf("EOL/weak cryptographic library %s %s detected", lib.Name, lib.Version),
			Remediation: firstNonEmpty(rule.Remediation, "Upgrade cryptographic library to a modern FIPS/PQC-capable version"),
		})
	}
	return out
}

func evalPolicyNoExposedMCPServers(rule PolicyRule, ds *policyEvalDataset, appFilter string) []PolicyViolation {
	seen := map[string]bool{}
	var out []PolicyViolation
	if ds.postureAll != nil {
		for _, f := range ds.postureAll.Findings {
			if f.CheckID != "mcp-server-exposed" || !matchesRuleScope(ds, appFilter, f.AppID, f.Environment, rule) {
				continue
			}
			k := fmt.Sprintf("%s|%s|%d", f.AppID, f.HostID, f.PID)
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, PolicyViolation{
				RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
				AppID: f.AppID, AppName: f.AppName, Environment: f.Environment, Team: f.Team,
				Target:      fmt.Sprintf("%s PID %d (%s)", f.Hostname, f.PID, f.ProcessName),
				Message:     f.Title,
				Remediation: firstNonEmpty(rule.Remediation, f.Remediation),
			})
		}
	}
	if ds.aiRadar != nil {
		out = append(out, evalExposedMCPFromRadar(rule, ds, appFilter, seen)...)
	}
	return out
}

func evalExposedMCPFromRadar(rule PolicyRule, ds *policyEvalDataset, appFilter string, seen map[string]bool) []PolicyViolation {
	var out []PolicyViolation
	for _, m := range ds.aiRadar.MCPServers {
		if m.DetectionSource != "live_process" && m.DetectionSource != "both" {
			continue
		}
		if m.Exposure != "internet-exposed" && m.Exposure != "network-exposed" {
			continue
		}
		if !matchesRuleScope(ds, appFilter, m.AppID, m.Environment, rule) || hasPrefixKey(seen, m.AppID+"|"+m.HostID+"|") {
			continue
		}
		seen[m.AppID+"|"+m.HostID+"|mcp"] = true
		out = append(out, PolicyViolation{
			RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
			AppID: m.AppID, AppName: m.AppName, Environment: m.Environment, Team: m.Team,
			Target:      fmt.Sprintf("%s (%s)", firstNonEmpty(m.Hostname, m.AppName), firstNonEmpty(m.ProcessName, m.Framework, "mcp-server")),
			Message:     fmt.Sprintf("Live MCP server exposed on %s interface", m.Exposure),
			Remediation: firstNonEmpty(rule.Remediation, "Switch MCP server to stdio transport or bind strictly to 127.0.0.1 behind an authenticated gateway"),
		})
	}
	return out
}

func hasPrefixKey(seen map[string]bool, prefix string) bool {
	for sk := range seen {
		if strings.HasPrefix(sk, prefix) {
			return true
		}
	}
	return false
}

// --- Declarative AND-ed Predicate Evaluator ---

type predicateHitAcc struct {
	targets []string
	reasons []string
}

func (p *predicateHitAcc) add(tgt, rsn string) {
	if tgt != "" && !containsStr(p.targets, tgt) {
		p.targets = append(p.targets, tgt)
	}
	if rsn != "" && !containsStr(p.reasons, rsn) {
		p.reasons = append(p.reasons, rsn)
	}
}

type predicateCheckFn func(a AppSummary, m *PolicyMatch, ds *policyEvalDataset, hits *predicateHitAcc) bool

var predicateChecks = []predicateCheckFn{
	predCheckRuntime,
	predCheckComponentOrLicense,
	predCheckPosture,
	predCheckMaxTLSDays,
	predCheckWeakCrypto,
	predCheckQuantumVulnerable,
	predCheckAISDK,
	predCheckMCPServer,
	predCheckMinCVSS,
	predCheckSignedImage,
	predCheckStandaloneLoaded,
}

// evaluatePredicateMatch evaluates a composable AND-ed PolicyMatch against ds.
// Used by both `type: custom_predicate` policy rules and custom YAML compliance controls.
func evaluatePredicateMatch(rule PolicyRule, m *PolicyMatch, ds *policyEvalDataset, appFilter string) []PolicyViolation {
	if m == nil || ds == nil {
		return nil
	}
	effEnv := firstNonEmpty(m.Environment, rule.Environment)
	effCrit := firstNonEmpty(m.Criticality, rule.Criticality)
	if !predicateHasAnyCriteria(m, effEnv, effCrit) {
		return nil
	}

	var violations []PolicyViolation
	for _, a := range ds.apps {
		if !appMatchesPredicateScope(a, ds, m, effEnv, effCrit, appFilter) {
			continue
		}
		hits := &predicateHitAcc{}
		if !evaluateAllPredicateChecks(a, m, ds, hits) {
			continue
		}
		violations = append(violations, buildPredicateViolation(rule, a, hits))
	}
	return violations
}

func predicateHasAnyCriteria(m *PolicyMatch, effEnv, effCrit string) bool {
	if effEnv != "" || effCrit != "" || m.BusinessUnit != "" || m.Team != "" || m.Platform != "" || len(m.ExposureIn) > 0 {
		return true
	}
	return m.Runtime != "" || m.RuntimeVersionLT != "" || m.ComponentMatch != "" ||
		len(m.LicenseIn) > 0 || len(m.PostureCheckIn) > 0 || m.MaxTLSDays > 0 ||
		m.WeakCrypto || m.QuantumVulnerable || m.AISDKDetected || m.MCPServerDetected ||
		m.MinCVSS > 0 || m.RequireSignedImage || m.RequireLoaded
}

func appMatchesPredicateScope(a AppSummary, ds *policyEvalDataset, m *PolicyMatch, effEnv, effCrit, appFilter string) bool {
	if appFilter != "" && !strings.EqualFold(a.ID, appFilter) {
		return false
	}
	if effEnv != "" && !strings.EqualFold(a.Environment, effEnv) {
		return false
	}
	if effCrit != "" && !strings.EqualFold(a.Criticality, effCrit) {
		return false
	}
	if m.BusinessUnit != "" && !strings.EqualFold(a.BusinessUnit, m.BusinessUnit) {
		return false
	}
	if m.Team != "" && !strings.EqualFold(a.Team, m.Team) {
		return false
	}
	procs := ds.procsByApp[a.ID]
	if m.Platform != "" && !appHasPlatform(a, procs, m.Platform) {
		return false
	}
	if len(m.ExposureIn) > 0 && !appMatchesExposure(a, procs, ds.mcpByApp[a.ID], m.ExposureIn) {
		return false
	}
	return true
}

func evaluateAllPredicateChecks(a AppSummary, m *PolicyMatch, ds *policyEvalDataset, hits *predicateHitAcc) bool {
	for _, fn := range predicateChecks {
		if !fn(a, m, ds, hits) {
			return false
		}
	}
	return true
}

func buildPredicateViolation(rule PolicyRule, a AppSummary, hits *predicateHitAcc) PolicyViolation {
	target := a.Name
	if len(hits.targets) > 0 {
		target = strings.Join(hits.targets, " | ")
	}
	msg := rule.Description
	if len(hits.reasons) > 0 {
		msg = strings.Join(hits.reasons, "; ")
	}
	if msg == "" {
		msg = fmt.Sprintf("Application %s matched custom predicate policy %s", a.Name, rule.ID)
	}
	return PolicyViolation{
		RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
		AppID: a.ID, AppName: a.Name, Environment: a.Environment, Team: a.Team,
		Target:      target,
		Message:     msg,
		Remediation: firstNonEmpty(rule.Remediation, rule.Description, "Remediate custom policy violation"),
	}
}

func predCheckRuntime(a AppSummary, m *PolicyMatch, ds *policyEvalDataset, hits *predicateHitAcc) bool {
	if m.Runtime == "" && m.RuntimeVersionLT == "" {
		return true
	}
	for _, p := range ds.procsByApp[a.ID] {
		if m.Runtime != "" && !strings.EqualFold(p.Runtime, m.Runtime) {
			continue
		}
		if m.RuntimeVersionLT != "" && (p.RuntimeVersion == "" || compareNumericVersions(p.RuntimeVersion, m.RuntimeVersionLT) >= 0) {
			continue
		}
		if len(m.ExposureIn) > 0 && !exposureMatchesAny(effectiveProcessExposure(p, a), m.ExposureIn) {
			continue
		}
		hits.add(fmt.Sprintf("%s · %s %s", p.Hostname, p.Runtime, p.RuntimeVersion),
			fmt.Sprintf("Runtime %s %s matched predicate", p.Runtime, p.RuntimeVersion))
		return true
	}
	return false
}

func predCheckComponentOrLicense(a AppSummary, m *PolicyMatch, ds *policyEvalDataset, hits *predicateHitAcc) bool {
	if m.ComponentMatch == "" && len(m.LicenseIn) == 0 {
		return true
	}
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
		desc := fmt.Sprintf("Component %s@%s matched", c.Name, c.Version)
		if len(m.LicenseIn) > 0 {
			desc = fmt.Sprintf("Component %s@%s carries license %s", c.Name, c.Version, c.License)
		}
		hits.add(fmt.Sprintf("%s@%s", c.Name, c.Version), desc)
		return true
	}
	return false
}

func predCheckPosture(a AppSummary, m *PolicyMatch, ds *policyEvalDataset, hits *predicateHitAcc) bool {
	if len(m.PostureCheckIn) == 0 {
		return true
	}
	for _, f := range ds.postureByApp[a.ID] {
		if stringMatchesAnyCI(f.CheckID, m.PostureCheckIn) {
			hits.add(fmt.Sprintf("%s (%s)", f.Hostname, f.CheckID), f.Title)
			return true
		}
	}
	return false
}

func predCheckMaxTLSDays(a AppSummary, m *PolicyMatch, ds *policyEvalDataset, hits *predicateHitAcc) bool {
	if m.MaxTLSDays <= 0 {
		return true
	}
	for _, c := range ds.certsByApp[a.ID] {
		if c.IsExpired || c.DaysUntilExpiry <= m.MaxTLSDays {
			hits.add(fmt.Sprintf("%s:%d (%s)", c.Hostname, c.Port, c.SubjectCN),
				fmt.Sprintf("TLS cert %s expires in %d day(s) (threshold <= %d)", c.SubjectCN, c.DaysUntilExpiry, m.MaxTLSDays))
			return true
		}
	}
	return false
}

func predCheckWeakCrypto(a AppSummary, m *PolicyMatch, ds *policyEvalDataset, hits *predicateHitAcc) bool {
	if !m.WeakCrypto {
		return true
	}
	for _, c := range ds.certsByApp[a.ID] {
		if isCertWeakClassic(c) {
			hits.add(fmt.Sprintf("%s:%d (%s)", c.Hostname, c.Port, c.SubjectCN),
				fmt.Sprintf("Weak classical crypto on %s (%s-%d %s)", c.SubjectCN, c.PublicKeyAlgo, c.KeySizeBits, c.TLSVersion))
			return true
		}
	}
	for _, lib := range ds.cryptoLibsByApp[a.ID] {
		if lib.QuantumStatus == "weak_classic" {
			hits.add(fmt.Sprintf("%s@%s", lib.Name, lib.Version),
				fmt.Sprintf("Weak/EOL crypto library %s %s", lib.Name, lib.Version))
			return true
		}
	}
	return false
}

func predCheckQuantumVulnerable(a AppSummary, m *PolicyMatch, ds *policyEvalDataset, hits *predicateHitAcc) bool {
	if !m.QuantumVulnerable {
		return true
	}
	for _, c := range ds.certsByApp[a.ID] {
		qs := c.QuantumStatus
		if qs == "" {
			qs = classifyServerQuantumStatus(c.PublicKeyAlgo, c.KeySizeBits, c.SignatureAlgo, c.WeakAlgo, c.TLSVersion)
		}
		if qs == "quantum_vulnerable" || qs == "weak_classic" {
			hits.add(fmt.Sprintf("%s:%d (%s)", c.Hostname, c.Port, c.SubjectCN),
				fmt.Sprintf("Quantum-vulnerable crypto on %s (%s-%d)", c.SubjectCN, c.PublicKeyAlgo, c.KeySizeBits))
			return true
		}
	}
	for _, lib := range ds.cryptoLibsByApp[a.ID] {
		if lib.QuantumStatus == "quantum_vulnerable" || lib.QuantumStatus == "weak_classic" {
			hits.add(fmt.Sprintf("%s@%s", lib.Name, lib.Version),
				fmt.Sprintf("Quantum-vulnerable crypto library %s %s", lib.Name, lib.Version))
			return true
		}
	}
	return false
}

func predCheckAISDK(a AppSummary, m *PolicyMatch, ds *policyEvalDataset, hits *predicateHitAcc) bool {
	if !m.AISDKDetected {
		return true
	}
	w, ok := ds.saasByApp[a.ID]
	if !ok {
		return false
	}
	hits.add(fmt.Sprintf("%s (%s)", a.Name, w.PrimaryProvider),
		fmt.Sprintf("SaaS LLM / AI SDK detected (%s)", strings.Join(w.Providers, ", ")))
	return true
}

func predCheckMCPServer(a AppSummary, m *PolicyMatch, ds *policyEvalDataset, hits *predicateHitAcc) bool {
	if !m.MCPServerDetected {
		return true
	}
	for _, srv := range ds.mcpByApp[a.ID] {
		if len(m.ExposureIn) > 0 && !exposureMatchesAny(srv.Exposure, m.ExposureIn) {
			continue
		}
		hits.add(fmt.Sprintf("%s (%s)", firstNonEmpty(srv.Hostname, a.Name), firstNonEmpty(srv.ProcessName, srv.DetectionSource)),
			fmt.Sprintf("MCP server detected (%s, exposure=%s)", srv.DetectionSource, srv.Exposure))
		return true
	}
	return false
}

func predCheckMinCVSS(a AppSummary, m *PolicyMatch, ds *policyEvalDataset, hits *predicateHitAcc) bool {
	if m.MinCVSS <= 0 {
		return true
	}
	for _, v := range ds.vulns {
		if v.CVSSScore < m.MinCVSS || v.IsSuppressed {
			continue
		}
		if br, ok := findMatchingBlastRadius(a.ID, v, m, ds.activeVEX); ok {
			hits.add(fmt.Sprintf("%s (%s@%s)", v.ID, br.PackageName, br.InstalledVersion),
				fmt.Sprintf("Vulnerability %s (CVSS %.1f >= %.1f)", v.ID, v.CVSSScore, m.MinCVSS))
			return true
		}
	}
	return false
}

func findMatchingBlastRadius(appID string, v VulnerabilitySummary, m *PolicyMatch, activeVEX map[string]VEXStatement) (VulnImpactTarget, bool) {
	for _, br := range v.BlastRadius {
		if br.AppID != appID {
			continue
		}
		if st, ok := activeVEX[v.ID+"|"+br.AppID]; ok && st.IsSuppressing() {
			continue
		}
		if m.RequireLoaded && !br.LoadedInMemory {
			continue
		}
		if len(m.ExposureIn) > 0 && !exposureMatchesAny(br.Exposure, m.ExposureIn) {
			continue
		}
		return br, true
	}
	return VulnImpactTarget{}, false
}

func predCheckSignedImage(a AppSummary, m *PolicyMatch, ds *policyEvalDataset, hits *predicateHitAcc) bool {
	if !m.RequireSignedImage {
		return true
	}
	for _, p := range ds.procsByApp[a.ID] {
		ref := firstNonEmpty(p.ImageSpec, p.ImageRef)
		if ref == "" {
			continue
		}
		if p.ImageSigned == nil || !*p.ImageSigned {
			hits.add(fmt.Sprintf("%s · %s", p.Hostname, ref),
				fmt.Sprintf("Container image %q lacks verified signature", ref))
			return true
		}
	}
	return false
}

func predCheckStandaloneLoaded(a AppSummary, m *PolicyMatch, ds *policyEvalDataset, hits *predicateHitAcc) bool {
	if !m.RequireLoaded || m.ComponentMatch != "" || len(m.LicenseIn) > 0 || m.MinCVSS > 0 {
		return true
	}
	for _, c := range ds.compsByApp[a.ID] {
		if c.LoadedInMemory {
			hits.add(fmt.Sprintf("%s@%s", c.Name, c.Version), "Loaded-in-memory library matched")
			return true
		}
	}
	return false
}

// --- Scope & Predicate Helper Utilities ---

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
