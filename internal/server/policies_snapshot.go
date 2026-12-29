package server

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

type candidateKEVHit struct {
	cve string
	pkg string
	ver string
	fix string
}

type candidateEvalContext struct {
	snap    *model.Snapshot
	appID   string
	appName string
	env     string
	now     time.Time
	kevHits map[string]candidateKEVHit
}

type candidateRuleEvalFunc func(rule PolicyRule, c *candidateEvalContext) []PolicyViolation

var candidateRuleEvaluators = map[string]candidateRuleEvalFunc{
	"no_kev_exposed":            evalCandidateNoKEVExposed,
	"no_prod_eol":               evalCandidateNoProdEOL,
	"no_high_risk_license":      evalCandidateNoHighRiskLicense,
	"no_critical_posture":       evalCandidateNoCriticalPosture,
	"no_mutable_container_tags": evalCandidateNoMutableContainerTags,
	"no_weak_crypto":            evalCandidateNoWeakCrypto,
	"no_exposed_mcp_servers":    evalCandidateNoExposedMCPServers,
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
	now := time.Now().UTC()
	candCtx := &candidateEvalContext{
		snap:    snap,
		appID:   makeAppID(appName, env),
		appName: appName,
		env:     env,
		now:     now,
		kevHits: s.loadCandidateKEVHits(ctx, snap.SBOM.Components),
	}

	report := &PolicyEvaluationReport{
		OverallStatus:   "PASS",
		FailOnThreshold: failOn,
		PolicySource:    source + " (pre-deploy-ci-gate)",
		EvaluatedAt:     now.Format(time.RFC3339),
		Results:         make([]PolicyRuleResult, 0, len(rules)),
	}
	threshold := policySeverityLevel(failOn)

	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		report.TotalRules++
		violations := evaluateCandidateRule(rule, candCtx)
		appendPolicyRuleResult(report, rule, violations, threshold)
	}
	return report, nil
}

func (s *Store) loadCandidateKEVHits(ctx context.Context, comps []model.CycloneDXComponent) map[string]candidateKEVHit {
	hits := map[string]candidateKEVHit{}
	if len(comps) == 0 {
		return hits
	}
	type kevEntry struct{ id, fix string }
	kevByPURL := map[string][]kevEntry{}
	rows, err := s.query(ctx, `
		SELECT cv.purl, v.id, cv.fixed_version
		FROM component_vulnerabilities cv
		JOIN vulnerabilities v ON v.id = cv.vuln_id
		WHERE v.is_kev = 1 AND cv.purl != ''
	`)
	if err == nil {
		for rows.Next() {
			var purl, vid, fix string
			if rows.Scan(&purl, &vid, &fix) == nil {
				kevByPURL[purl] = append(kevByPURL[purl], kevEntry{id: vid, fix: fix})
			}
		}
		rows.Close()
	}
	for _, c := range comps {
		if c.PURL == "" {
			continue
		}
		for _, k := range kevByPURL[c.PURL] {
			hits[k.id+"|"+c.PURL] = candidateKEVHit{cve: k.id, pkg: c.Name, ver: c.Version, fix: k.fix}
		}
	}
	return hits
}

func evaluateCandidateRule(rule PolicyRule, c *candidateEvalContext) []PolicyViolation {
	effEnv := rule.Environment
	if rule.Match != nil && rule.Match.Environment != "" {
		effEnv = rule.Match.Environment
	}
	if effEnv != "" && !strings.EqualFold(c.env, effEnv) {
		return []PolicyViolation{}
	}
	fn, ok := candidateRuleEvaluators[rule.Type]
	if !ok {
		return []PolicyViolation{}
	}
	out := fn(rule, c)
	if out == nil {
		return []PolicyViolation{}
	}
	return out
}

func evalCandidateNoKEVExposed(rule PolicyRule, c *candidateEvalContext) []PolicyViolation {
	var out []PolicyViolation
	for _, hit := range c.kevHits {
		out = append(out, PolicyViolation{
			RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
			AppID: c.appID, AppName: c.appName, Environment: c.env, Team: c.snap.App.Team,
			Target:      fmt.Sprintf("%s@%s", hit.pkg, hit.ver),
			Message:     fmt.Sprintf("Candidate artifact contains actively exploited CISA KEV %s", hit.cve),
			Remediation: fmt.Sprintf("Upgrade %s to %s before deploying", hit.pkg, firstNonEmpty(hit.fix, "latest patched release")),
		})
	}
	return out
}

func evalCandidateNoProdEOL(rule PolicyRule, c *candidateEvalContext) []PolicyViolation {
	var out []PolicyViolation
	for _, p := range c.snap.Processes {
		if eol := EvaluateRuntimeEOL(p.Runtime, p.RuntimeVersion, c.now); eol.Status == "eol" {
			out = append(out, PolicyViolation{
				RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
				AppID: c.appID, AppName: c.appName, Environment: c.env, Team: c.snap.App.Team,
				Target:      fmt.Sprintf("%s %s", p.Runtime, p.RuntimeVersion),
				Message:     fmt.Sprintf("Candidate image uses End-of-Life runtime %s %s (EOL %s)", p.Runtime, p.RuntimeVersion, eol.EOLDate),
				Remediation: fmt.Sprintf("Rebase container onto supported %s %s", p.Runtime, firstNonEmpty(eol.LatestCycle, "LTS")),
			})
		}
	}
	return out
}

func evalCandidateNoHighRiskLicense(rule PolicyRule, c *candidateEvalContext) []PolicyViolation {
	var out []PolicyViolation
	for _, comp := range c.snap.SBOM.Components {
		lic := comp.PrimaryLicense()
		cls := ClassifyLicenseRisk(lic)
		if cls.Risk != "high" {
			continue
		}
		out = append(out, PolicyViolation{
			RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
			AppID: c.appID, AppName: c.appName, Environment: c.env, Team: c.snap.App.Team,
			Target:      fmt.Sprintf("%s@%s", comp.Name, comp.Version),
			Message:     fmt.Sprintf("Candidate artifact introduces high-risk license %s (%s)", lic, cls.Reason),
			Remediation: "Replace with MIT/Apache-2.0 dependency or obtain legal sign-off",
		})
	}
	return out
}

func evalCandidateNoCriticalPosture(rule PolicyRule, c *candidateEvalContext) []PolicyViolation {
	var out []PolicyViolation
	for _, sf := range c.snap.SecurityFindings {
		if !strings.EqualFold(sf.Severity, "CRITICAL") {
			continue
		}
		out = append(out, PolicyViolation{
			RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
			AppID: c.appID, AppName: c.appName, Environment: c.env, Team: c.snap.App.Team,
			Target: sf.CheckID, Message: sf.Title, Remediation: sf.Remediation,
		})
	}
	return out
}

func evalCandidateNoMutableContainerTags(rule PolicyRule, c *candidateEvalContext) []PolicyViolation {
	var out []PolicyViolation
	for _, p := range c.snap.Processes {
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
		out = append(out, PolicyViolation{
			RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
			AppID: c.appID, AppName: c.appName, Environment: c.env, Team: c.snap.App.Team,
			Target:      ref,
			Message:     msg,
			Remediation: "Pin image reference to @sha256 digest and sign with Cosign before deploying",
		})
	}
	return out
}

func evalCandidateNoWeakCrypto(rule PolicyRule, c *candidateEvalContext) []PolicyViolation {
	var out []PolicyViolation
	for _, tc := range c.snap.TLSCerts {
		qs := tc.QuantumStatus
		if qs == "" {
			qs = classifyServerQuantumStatus(tc.PublicKeyAlgo, tc.KeySizeBits, tc.SignatureAlgo, tc.WeakAlgo, tc.TLSVersion)
		}
		if qs != "weak_classic" && !tc.WeakAlgo && !isServerWeakTLSVersion(tc.TLSVersion) {
			continue
		}
		out = append(out, PolicyViolation{
			RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
			AppID: c.appID, AppName: c.appName, Environment: c.env, Team: c.snap.App.Team,
			Target:      firstNonEmpty(tc.SubjectCN, tc.Source),
			Message:     fmt.Sprintf("Candidate artifact contains weak classical crypto (%s-%d %s)", tc.PublicKeyAlgo, tc.KeySizeBits, tc.TLSVersion),
			Remediation: "Replace weak keys/protocols with ECDSA P-256/RSA>=2048 and TLS 1.2/1.3",
		})
	}
	return out
}

func evalCandidateNoExposedMCPServers(rule PolicyRule, c *candidateEvalContext) []PolicyViolation {
	var out []PolicyViolation
	for _, sf := range c.snap.SecurityFindings {
		if sf.CheckID != "mcp-server-exposed" {
			continue
		}
		out = append(out, PolicyViolation{
			RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity,
			AppID: c.appID, AppName: c.appName, Environment: c.env, Team: c.snap.App.Team,
			Target: sf.CheckID, Message: sf.Title, Remediation: sf.Remediation,
		})
	}
	return out
}
