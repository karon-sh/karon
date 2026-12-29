package server

import (
	"context"
	"sort"
	"strings"
)

// LicenseClassification describes the legal/supply-chain risk tier of an SPDX license string.
type LicenseClassification struct {
	License string `json:"license"`
	Risk    string `json:"risk"` // high, medium, low, unknown
	Reason  string `json:"reason"`
}

// LicenseFinding represents a concrete component carrying a notable software license.
type LicenseFinding struct {
	AppID       string `json:"app_id"`
	AppName     string `json:"app_name"`
	Environment string `json:"environment"`
	Team        string `json:"team"`
	Criticality string `json:"criticality"`
	Hostname    string `json:"hostname"`
	PackageName string `json:"package_name"`
	Version     string `json:"version"`
	Ecosystem   string `json:"ecosystem"`
	SourceDir   string `json:"source_dir"`
	License     string `json:"license"`
	Risk        string `json:"risk"`
	Reason      string `json:"reason"`
}

// LicenseSummaryResponse aggregates org-wide software license distribution and copyleft/commercial risk findings.
type LicenseSummaryResponse struct {
	TotalComponents    int              `json:"total_components"`
	LicensedComponents int              `json:"licensed_components"`
	RiskCounts         map[string]int   `json:"risk_counts"`
	TopLicenses        []CountItem      `json:"top_licenses"`
	Findings           []LicenseFinding `json:"findings"`
}

// ClassifyLicenseRisk classifies an SPDX license ID or expression into high (strong copyleft / source-available),
// medium (weak copyleft), low (permissive), or unknown.
func ClassifyLicenseRisk(raw string) LicenseClassification {
	lic := strings.TrimSpace(raw)
	if lic == "" {
		return LicenseClassification{License: "", Risk: "unknown", Reason: "No SPDX license metadata detected"}
	}
	tokens := tokenizeSPDX(strings.ToUpper(lic))
	p := spdxParser{tokens: tokens}
	c := p.parseOr()
	c.License = lic
	return c
}

type spdxParser struct {
	tokens []string
	pos    int
}

func tokenizeSPDX(u string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(u); i++ {
		ch := u[i]
		switch ch {
		case '(', ')':
			flush()
			out = append(out, string(ch))
		case ' ', '\t', '\r', '\n':
			flush()
		default:
			cur.WriteByte(ch)
		}
	}
	flush()
	return out
}

func (p *spdxParser) parseOr() LicenseClassification {
	best := p.parseAnd()
	orRank := func(r string) int {
		switch r {
		case "low":
			return 1
		case "medium":
			return 2
		case "unknown":
			return 3
		default:
			return 4
		}
	}
	for p.pos < len(p.tokens) && p.tokens[p.pos] == "OR" {
		p.pos++
		rhs := p.parseAnd()
		if orRank(rhs.Risk) < orRank(best.Risk) {
			best = rhs
		}
	}
	return best
}

func (p *spdxParser) parseAnd() LicenseClassification {
	worst := p.parseAtom()
	andRank := func(r string) int {
		switch r {
		case "high":
			return 4
		case "medium":
			return 3
		case "unknown":
			return 2
		default:
			return 1
		}
	}
	for p.pos < len(p.tokens) && p.tokens[p.pos] == "AND" {
		p.pos++
		rhs := p.parseAtom()
		if andRank(rhs.Risk) > andRank(worst.Risk) {
			worst = rhs
		}
	}
	return worst
}

func (p *spdxParser) parseAtom() LicenseClassification {
	if p.pos < len(p.tokens) && p.tokens[p.pos] == "(" {
		p.pos++
		inner := p.parseOr()
		if p.pos < len(p.tokens) && p.tokens[p.pos] == ")" {
			p.pos++
		}
		return inner
	}
	var parts []string
	for p.pos < len(p.tokens) {
		tok := p.tokens[p.pos]
		if tok == "AND" || tok == "OR" || tok == ")" {
			break
		}
		if tok == "(" {
			break
		}
		parts = append(parts, tok)
		p.pos++
	}
	return classifySingleLicense(strings.Join(parts, " "))
}

type licensePatternRule struct {
	substrings []string
	result     LicenseClassification
}

var highRiskLicenseRules = []licensePatternRule{
	{substrings: []string{"AGPL"}, result: LicenseClassification{Risk: "high", Reason: "Strong network copyleft (AGPL) — triggers source disclosure for SaaS/networked apps"}},
	{substrings: []string{"SSPL"}, result: LicenseClassification{Risk: "high", Reason: "Server Side Public License (SSPL) — commercial/cloud service restriction"}},
	{substrings: []string{"BUSL", "BSL-1"}, result: LicenseClassification{Risk: "high", Reason: "Business Source License (BSL) — non-OSI source-available production restriction"}},
	{substrings: []string{"ELASTIC-2"}, result: LicenseClassification{Risk: "high", Reason: "Elastic License 2.0 — source-available production restriction"}},
	{substrings: []string{"CPAL", "OSL-3"}, result: LicenseClassification{Risk: "high", Reason: "Network reciprocal license — legal review required"}},
}

var mediumCopyleftTokens = []string{"MPL-", "EPL-", "CDDL", "EUPL", "CC-BY-SA"}

var permissiveExactSPDX = map[string]bool{
	"MIT": true, "ISC": true, "0BSD": true, "UNLICENSE": true, "ZLIB": true, "WTFPL": true, "BLUEOAK-1.0.0": true,
}

var permissivePrefixSPDX = []string{"MIT-", "APACHE", "BSD", "PSF", "ARTISTIC", "CC0"}

func containsAnySubstring(u string, subs []string) bool {
	for _, s := range subs {
		if strings.Contains(u, s) {
			return true
		}
	}
	return false
}

func hasAnyPrefix(u string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(u, p) {
			return true
		}
	}
	return false
}

func classifySingleLicense(u string) LicenseClassification {
	for _, rule := range highRiskLicenseRules {
		if containsAnySubstring(u, rule.substrings) {
			return rule.result
		}
	}
	if strings.Contains(u, "GPL") && !containsAnySubstring(u, []string{"LGPL", "CLASSPATH", "WITH CLASSPATH-EXCEPTION"}) {
		return LicenseClassification{Risk: "high", Reason: "Strong copyleft (GPL) — review linking/distribution obligations"}
	}
	if strings.Contains(u, "LGPL") {
		return LicenseClassification{Risk: "medium", Reason: "Weak copyleft (LGPL) — safe if dynamically linked; review static bundling"}
	}
	if containsAnySubstring(u, mediumCopyleftTokens) {
		return LicenseClassification{Risk: "medium", Reason: "File-level weak copyleft — modifications to covered files must remain open"}
	}
	if permissiveExactSPDX[u] || hasAnyPrefix(u, permissivePrefixSPDX) || strings.Contains(u, "CLASSPATH") {
		return LicenseClassification{Risk: "low", Reason: "Permissive open-source license"}
	}
	return LicenseClassification{Risk: "unknown", Reason: "Non-standard or unverified license identifier"}
}

// GetLicenseSummary returns org-wide open-source license risk metrics and actionable findings.
func (s *Store) GetLicenseSummary(ctx context.Context, riskFilter string) (*LicenseSummaryResponse, error) {
	tenantID := TenantFromContext(ctx)
	resp := &LicenseSummaryResponse{
		RiskCounts:  map[string]int{"high": 0, "medium": 0, "low": 0, "unknown": 0},
		TopLicenses: []CountItem{},
		Findings:    []LicenseFinding{},
	}

	_ = s.queryRow(ctx, `SELECT COUNT(*) FROM components WHERE tenant_id = ? AND type != 'operating-system'`, tenantID).Scan(&resp.TotalComponents)
	_ = s.queryRow(ctx, `SELECT COUNT(*) FROM components WHERE tenant_id = ? AND type != 'operating-system' AND license_id != ''`, tenantID).Scan(&resp.LicensedComponents)

	if rows, err := s.query(ctx, `
		SELECT license_risk, COUNT(*)
		FROM components
		WHERE tenant_id = ? AND type != 'operating-system'
		GROUP BY license_risk
	`, tenantID); err == nil {
		for rows.Next() {
			var risk string
			var cnt int
			if rows.Scan(&risk, &cnt) == nil {
				if risk == "" {
					risk = "unknown"
				}
				resp.RiskCounts[risk] += cnt
			}
		}
		rows.Close()
	}

	if rows, err := s.query(ctx, `
		SELECT license_id, COUNT(*) AS cnt
		FROM components
		WHERE tenant_id = ? AND license_id != ''
		GROUP BY license_id
		ORDER BY cnt DESC, license_id ASC
		LIMIT 12
	`, tenantID); err == nil {
		for rows.Next() {
			var lic string
			var cnt int
			if rows.Scan(&lic, &cnt) == nil {
				resp.TopLicenses = append(resp.TopLicenses, CountItem{Label: lic, Count: cnt})
			}
		}
		rows.Close()
	}

	where := `WHERE c.tenant_id = ? AND c.license_id != ''`
	args := []any{tenantID}
	rf := strings.ToLower(strings.TrimSpace(riskFilter))
	if rf != "" && rf != "all" {
		where += ` AND c.license_risk = ?`
		args = append(args, rf)
	}

	rows, err := s.query(ctx, `
		SELECT c.app_id, a.name, a.environment, a.team, a.criticality, h.hostname,
		       c.name, c.version, c.ecosystem, c.source_dir, c.license_id, c.license_risk
		FROM components c
		JOIN apps a ON c.app_id = a.id AND a.tenant_id = c.tenant_id
		JOIN hosts h ON c.host_id = h.id AND h.tenant_id = c.tenant_id
		`+where+`
		ORDER BY CASE c.license_risk WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
		         a.criticality ASC, a.name ASC, c.name ASC
		LIMIT 300
	`, args...)
	if err != nil {
		return resp, err
	}
	defer rows.Close()

	seen := map[string]bool{}
	for rows.Next() {
		var f LicenseFinding
		if err := rows.Scan(
			&f.AppID, &f.AppName, &f.Environment, &f.Team, &f.Criticality, &f.Hostname,
			&f.PackageName, &f.Version, &f.Ecosystem, &f.SourceDir, &f.License, &f.Risk,
		); err != nil {
			return resp, err
		}
		k := f.AppID + "|" + f.PackageName + "|" + f.Version + "|" + f.License
		if seen[k] {
			continue
		}
		seen[k] = true
		f.Reason = ClassifyLicenseRisk(f.License).Reason
		resp.Findings = append(resp.Findings, f)
	}

	// Ensure stable deterministic order
	sort.SliceStable(resp.Findings, func(i, j int) bool {
		rank := func(r string) int {
			switch r {
			case "high":
				return 1
			case "medium":
				return 2
			case "low":
				return 3
			default:
				return 4
			}
		}
		ri, rj := rank(resp.Findings[i].Risk), rank(resp.Findings[j].Risk)
		if ri != rj {
			return ri < rj
		}
		return resp.Findings[i].AppName < resp.Findings[j].AppName
	})

	return resp, nil
}
