package server

import (
	"context"
	"encoding/csv"
	"fmt"
	"html"
	"io"
	"strconv"
	"strings"
	"time"
)

// ExecutiveBriefing bundles all CTO/CISO boardroom KPIs into one structured report.
type ExecutiveBriefing struct {
	GeneratedAt     string                  `json:"generated_at"`
	OrgScore        int                     `json:"org_score"`
	OrgGrade        string                  `json:"org_grade"`
	Overview        *OverviewResponse       `json:"overview"`
	Scorecards      *ScorecardsResponse     `json:"scorecards"`
	Topology        *ServiceTopologyResponse `json:"topology"`
	Posture         *PostureSummaryResponse `json:"posture"`
	Licenses        *LicenseSummaryResponse `json:"licenses"`
	DORACompliance  *ComplianceReport       `json:"dora_compliance"`
	PCICompliance   *ComplianceReport       `json:"pci_compliance"`
	PolicySummary   *PolicyEvaluationReport `json:"policy_summary"`
	TopActions      []string                `json:"top_actions"`
}

// BuildExecutiveBriefing gathers a holistic boardroom snapshot across risk, compliance, licenses, attack paths, and teams.
func (s *Store) BuildExecutiveBriefing(ctx context.Context, rules []PolicyRule, policySource string) (*ExecutiveBriefing, error) {
	ov, err := s.GetOverview(ctx)
	if err != nil {
		return nil, err
	}
	sc, _ := s.GetScorecards(ctx)
	topo, _ := s.GetServiceTopology(ctx)
	posture, _ := s.GetPostureSummary(ctx, "", "")
	lic, _ := s.GetLicenseSummary(ctx, "high")
	dora, _ := s.EvaluateCompliance(ctx, "dora")
	pci, _ := s.EvaluateCompliance(ctx, "pci-dss")
	pol, _ := s.EvaluatePolicies(ctx, rules, policySource, "", "high")
	return buildExecutiveBriefingFromData(ov, sc, topo, posture, lic, dora, pci, pol), nil
}

func buildExecutiveBriefingFromData(
	ov *OverviewResponse,
	sc *ScorecardsResponse,
	topo *ServiceTopologyResponse,
	posture *PostureSummaryResponse,
	lic *LicenseSummaryResponse,
	dora *ComplianceReport,
	pci *ComplianceReport,
	pol *PolicyEvaluationReport,
) *ExecutiveBriefing {
	if ov == nil {
		ov = &OverviewResponse{}
	}
	orgScore, orgGrade := 100, "A"
	if sc != nil {
		orgScore, orgGrade = sc.OrgScore, sc.OrgGrade
	}

	actions := []string{}
	if ov.KEVCount > 0 {
		actions = append(actions, fmt.Sprintf("P0: Patch %d actively exploited CISA KEV vulnerabilities across live production workloads.", ov.KEVCount))
	}
	if topo != nil && len(topo.AttackPaths) > 0 {
		actions = append(actions, fmt.Sprintf("P0: Break %d live attack path(s) connecting exposed/KEV apps to Tier-1 services or datastores (top: %s).", len(topo.AttackPaths), topo.AttackPaths[0].Summary))
	}
	if posture != nil && posture.SeverityCounts["CRITICAL"] > 0 {
		actions = append(actions, fmt.Sprintf("P0: Remediate %d critical runtime misconfiguration(s) (exposed debuggers, unencrypted datastores, privileged containers).", posture.SeverityCounts["CRITICAL"]))
	}
	if ov.ExpiredCerts+ov.ExpiringCerts > 0 {
		actions = append(actions, fmt.Sprintf("P1: Renew %d expired / expiring TLS certificate(s) before service outage.", ov.ExpiredCerts+ov.ExpiringCerts))
	}
	if ov.HighRiskLicenses > 0 {
		actions = append(actions, fmt.Sprintf("P1: Complete legal review for %d high-risk copyleft/source-available library instance(s) (AGPL/GPL/BSL).", ov.HighRiskLicenses))
	}
	if ov.EOLProcesses > 0 || ov.EOLHosts > 0 {
		actions = append(actions, fmt.Sprintf("P2: Schedule modernization for %d End-of-Life runtimes and %d EOL operating systems.", ov.EOLProcesses, ov.EOLHosts))
	}

	return &ExecutiveBriefing{
		GeneratedAt:    time.Now().UTC().Format(time.RFC3339),
		OrgScore:       orgScore,
		OrgGrade:       orgGrade,
		Overview:       ov,
		Scorecards:     sc,
		Topology:       topo,
		Posture:        posture,
		Licenses:       lic,
		DORACompliance: dora,
		PCICompliance:  pci,
		PolicySummary:  pol,
		TopActions:     actions,
	}
}

// RenderExecutiveBriefingHTML generates a clean, self-contained print-to-PDF CTO/CISO executive briefing.
func RenderExecutiveBriefingHTML(b *ExecutiveBriefing) string {
	if b == nil {
		b = &ExecutiveBriefing{OrgScore: 100, OrgGrade: "A", Overview: &OverviewResponse{}}
	}
	var sb strings.Builder
	sb.WriteString(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Karon Executive Runtime & Cyber Briefing</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 32px; background: #f8fafc; line-height: 1.5; }
  .sheet { max-width: 980px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 36px 40px; box-shadow: 0 4px 20px rgba(15,23,42,0.06); }
  .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 16px; margin-bottom: 24px; }
  h1 { margin: 0; font-size: 24px; letter-spacing: -0.02em; }
  .sub { color: #475569; font-size: 13px; margin-top: 4px; }
  .grade-box { text-align: right; }
  .grade { display: inline-block; font-size: 28px; font-weight: 800; padding: 6px 16px; border-radius: 8px; background: #eef2ff; color: #3730a3; border: 1px solid #c7d2fe; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }
  .kpi { border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px; background: #f8fafc; }
  .kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #64748b; font-weight: 600; }
  .kpi-val { font-size: 24px; font-weight: 700; margin-top: 4px; color: #0f172a; }
  .kpi-val.danger { color: #be123c; }
  h2 { font-size: 15px; text-transform: uppercase; letter-spacing: 0.04em; color: #334155; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; margin-top: 26px; }
  ul.actions { padding-left: 20px; }
  ul.actions li { margin: 8px 0; font-size: 13.5px; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; margin-top: 10px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; }
  th { background: #f1f5f9; font-weight: 600; color: #334155; text-transform: uppercase; font-size: 11px; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
  .pill-crit { background: #ffe4e6; color: #9f1239; }
  .pill-ok { background: #d1fae5; color: #065f46; }
  .print-btn { background: #4f46e5; color: #fff; border: 0; border-radius: 6px; padding: 8px 14px; font-weight: 600; cursor: pointer; font-size: 12px; }
  @media print { body { background: #fff; padding: 0; } .sheet { border: 0; box-shadow: none; padding: 0; } .no-print { display: none; } }
</style>
</head>
<body>
<div class="sheet">
  <div class="header">
    <div>
      <h1>Karon Executive Runtime &amp; Cyber Landscape Briefing</h1>
      <div class="sub">Generated ` + html.EscapeString(b.GeneratedAt) + ` · Live Production Ground-Truth Inventory</div>
    </div>
    <div class="grade-box">
      <div class="grade">Grade ` + html.EscapeString(b.OrgGrade) + ` · ` + fmt.Sprintf("%d/100", b.OrgScore) + `</div>
      <div class="no-print" style="margin-top:8px"><button class="print-btn" onclick="window.print()">Print / Save as PDF</button></div>
    </div>
  </div>
`)

	ov := b.Overview
	if ov == nil {
		ov = &OverviewResponse{}
	}
	doraPct := 0
	if b.DORACompliance != nil {
		doraPct = b.DORACompliance.ScorePercent
	}
	pciPct := 0
	if b.PCICompliance != nil {
		pciPct = b.PCICompliance.ScorePercent
	}
	attackCnt := 0
	if b.Topology != nil {
		attackCnt = len(b.Topology.AttackPaths)
	}

	fmt.Fprintf(&sb, `  <div class="kpis">
    <div class="kpi"><div class="kpi-label">Live Applications / Hosts</div><div class="kpi-val">%d / %d</div></div>
    <div class="kpi"><div class="kpi-label">Active CISA KEVs / CVEs</div><div class="kpi-val danger">%d / %d</div></div>
    <div class="kpi"><div class="kpi-label">EOL Runtimes / Posture</div><div class="kpi-val danger">%d / %d</div></div>
    <div class="kpi"><div class="kpi-label">DORA / PCI-DSS 4.0</div><div class="kpi-val">%d%% / %d%%</div></div>
  </div>
`, ov.TotalApps, ov.TotalHosts, ov.KEVCount, ov.UniqueCVEs, ov.EOLProcesses, ov.PostureFindings, doraPct, pciPct)

	sb.WriteString(`  <h2>Prioritized Executive Actions</h2><ul class="actions">`)
	if len(b.TopActions) == 0 {
		sb.WriteString(`<li>All monitored production workloads currently satisfy Karon baseline governance controls.</li>`)
	} else {
		for _, act := range b.TopActions {
			sb.WriteString(`<li>` + html.EscapeString(act) + `</li>`)
		}
	}
	sb.WriteString(`</ul>`)

	if b.Topology != nil && len(b.Topology.AttackPaths) > 0 {
		fmt.Fprintf(&sb, `  <h2>Live Blast-Radius Attack Paths (%d)</h2><table><thead><tr><th>Severity</th><th>Live Path</th><th>Risk Driver</th></tr></thead><tbody>`, attackCnt)
		for i, ap := range b.Topology.AttackPaths {
			if i >= 8 {
				break
			}
			fmt.Fprintf(&sb, `<tr><td><span class="pill pill-crit">%s</span></td><td><strong>%s</strong></td><td>%s</td></tr>`,
				html.EscapeString(ap.Severity), html.EscapeString(ap.Summary), html.EscapeString(ap.Reason))
		}
		sb.WriteString(`</tbody></table>`)
	}

	if b.Scorecards != nil && len(b.Scorecards.Teams) > 0 {
		sb.WriteString(`  <h2>Engineering Team Hygiene League Table</h2><table><thead><tr><th>Team</th><th>Grade</th><th>Apps</th><th>KEV</th><th>EOL</th><th>TLS Alerts</th><th>High-Risk Lic</th><th>Git Provenance</th></tr></thead><tbody>`)
		for _, t := range b.Scorecards.Teams {
			fmt.Fprintf(&sb, `<tr><td><strong>%s</strong></td><td>%s (%d)</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d%%</td></tr>`,
				html.EscapeString(t.Team), html.EscapeString(t.Grade), t.Score, t.AppCount, t.KEVCount, t.EOLCount, t.ExpiringCerts, t.HighRiskLicenses, t.ProvenanceCoverage)
		}
		sb.WriteString(`</tbody></table>`)
	}

	if b.Licenses != nil && len(b.Licenses.Findings) > 0 {
		sb.WriteString(`  <h2>High-Risk Open-Source License Findings (Legal Review)</h2><table><thead><tr><th>License</th><th>Package</th><th>Application</th><th>Team</th></tr></thead><tbody>`)
		for i, f := range b.Licenses.Findings {
			if i >= 10 {
				break
			}
			fmt.Fprintf(&sb, `<tr><td><span class="pill pill-crit">%s</span></td><td>%s@%s</td><td>%s</td><td>%s</td></tr>`,
				html.EscapeString(f.License), html.EscapeString(f.PackageName), html.EscapeString(f.Version), html.EscapeString(f.AppName), html.EscapeString(f.Team))
		}
		sb.WriteString(`</tbody></table>`)
	}

	sb.WriteString(`</div></body></html>`)
	return sb.String()
}

// --- Historical Fleet Snapshot Time-Travel & Executive Diff ---

// ExecutiveDiffSnapshot holds all tracked KPIs for one historical metric_date.
type ExecutiveDiffSnapshot struct {
	Date             string `json:"date"`
	OrgScore         int    `json:"org_score"`
	HygieneScore     int    `json:"hygiene_score"`
	OrgGrade         string `json:"org_grade"`
	TotalApps        int    `json:"total_apps"`
	TotalHosts       int    `json:"total_hosts"`
	TotalProcesses   int    `json:"total_processes"`
	KEVCount         int    `json:"kev_count"`
	UniqueCVEs       int    `json:"unique_cves"`
	CriticalCVEs     int    `json:"critical_cves"`
	ExploitableCVEs  int    `json:"exploitable_cves"`
	EOLProcesses     int    `json:"eol_processes"`
	EOLHosts         int    `json:"eol_hosts"`
	ShadowProcesses  int    `json:"shadow_processes"`
	ExpiredCerts     int    `json:"expired_certs"`
	ExpiringCerts    int    `json:"expiring_certs"`
	HighRiskLicenses int    `json:"high_risk_licenses"`
	PostureFindings  int    `json:"posture_findings"`
}

// ExecutiveDiffDeltas holds signed deltas (to - from) across key executive metrics.
type ExecutiveDiffDeltas struct {
	OrgScore         int `json:"org_score"`
	HygieneScore     int `json:"hygiene_score"`
	KEVCount         int `json:"kev_count"`
	CriticalCVEs     int `json:"critical_cves"`
	UniqueCVEs       int `json:"unique_cves"`
	EOLProcesses     int `json:"eol_processes"`
	EOLHosts         int `json:"eol_hosts"`
	PostureFindings  int `json:"posture_findings"`
	TotalApps        int `json:"total_apps"`
	TotalHosts       int `json:"total_hosts"`
	ShadowProcesses  int `json:"shadow_processes"`
	HighRiskLicenses int `json:"high_risk_licenses"`
	ExpiringCerts    int `json:"expiring_certs"`
}

// ExecutiveDiffMetric represents one row in the executive time-travel comparison table.
type ExecutiveDiffMetric struct {
	Key       string `json:"key"`
	Label     string `json:"label"`
	FromValue int    `json:"from_value"`
	ToValue   int    `json:"to_value"`
	Delta     int    `json:"delta"`
	Trend     string `json:"trend"` // improved, regressed, unchanged
}

// ExecutiveDiffResponse powers GET /api/v1/briefing/diff?from=YYYY-MM-DD&to=YYYY-MM-DD&range=7d|30d&format=json|csv|html.
type ExecutiveDiffResponse struct {
	GeneratedAt    string                `json:"generated_at"`
	Range          string                `json:"range"`
	FromDate       string                `json:"from_date"`
	ToDate         string                `json:"to_date"`
	OverallTrend   string                `json:"overall_trend"` // improved, regressed, unchanged
	Headline       string                `json:"headline"`
	AvailableDates []string              `json:"available_dates"`
	From           ExecutiveDiffSnapshot `json:"from"`
	To             ExecutiveDiffSnapshot `json:"to"`
	Deltas         ExecutiveDiffDeltas   `json:"deltas"`
	Metrics        []ExecutiveDiffMetric `json:"metrics"`
}

// BuildExecutiveDiff compares two dates in daily_metrics (defaulting to 30d / earliest-vs-latest,
// or 7d when rangeParam == "7d") and computes exact deltas and trends for UI time-travel & exports.
func (s *Store) BuildExecutiveDiff(ctx context.Context, fromParam, toParam, rangeParam string) (*ExecutiveDiffResponse, error) {
	points, err := s.loadDailyMetricPointsForDiff(ctx)
	if err != nil {
		return nil, err
	}

	avail := make([]string, 0, len(points))
	for _, p := range points {
		avail = append(avail, p.Date)
	}

	rng := normalizeExecutiveDiffRange(fromParam, toParam, rangeParam)
	fromPt, toPt := selectExecutiveDiffWindow(points, fromParam, toParam, rng)

	fromS := dailyMetricToDiffSnapshot(fromPt)
	toS := dailyMetricToDiffSnapshot(toPt)
	deltas := computeExecutiveDiffDeltas(fromS, toS)
	metrics := buildExecutiveDiffMetrics(fromS, toS, deltas)
	overall := classifyExecutiveOverallTrend(deltas)

	headline := fmt.Sprintf("Fleet posture %s between %s and %s: Hygiene %+d pts (%d -> %d), CISA KEVs %+d, Critical CVEs %+d, EOL Runtimes %+d, Posture Findings %+d.",
		overall, fromS.Date, toS.Date, deltas.HygieneScore, fromS.HygieneScore, toS.HygieneScore,
		deltas.KEVCount, deltas.CriticalCVEs, deltas.EOLProcesses, deltas.PostureFindings)

	return &ExecutiveDiffResponse{
		GeneratedAt:    time.Now().UTC().Format(time.RFC3339),
		Range:          rng,
		FromDate:       fromS.Date,
		ToDate:         toS.Date,
		OverallTrend:   overall,
		Headline:       headline,
		AvailableDates: avail,
		From:           fromS,
		To:             toS,
		Deltas:         deltas,
		Metrics:        metrics,
	}, nil
}

func (s *Store) loadDailyMetricPointsForDiff(ctx context.Context) ([]DailyMetricPoint, error) {
	tenantID := TenantFromContext(ctx)
	rows, err := s.query(ctx, `
		SELECT metric_date, total_apps, total_hosts, total_processes, eol_processes, eol_hosts,
		       shadow_processes, unique_cves, kev_count, exploitable_cves, expired_certs,
		       expiring_certs, high_risk_licenses, avg_hygiene_score, critical_cves, posture_findings
		FROM daily_metrics
		WHERE tenant_id = ?
		ORDER BY metric_date ASC
		LIMIT 365
	`, tenantID)
	if err != nil {
		return nil, err
	}
	var points []DailyMetricPoint
	for rows.Next() {
		var p DailyMetricPoint
		if rows.Scan(
			&p.Date, &p.TotalApps, &p.TotalHosts, &p.TotalProcesses, &p.EOLProcesses, &p.EOLHosts,
			&p.ShadowProcesses, &p.UniqueCVEs, &p.KEVCount, &p.ExploitableCVEs, &p.ExpiredCerts,
			&p.ExpiringCerts, &p.HighRiskLicenses, &p.AvgHygieneScore, &p.CriticalCVEs, &p.PostureFindings,
		) == nil {
			points = append(points, p)
		}
	}
	rows.Close()

	if len(points) == 0 {
		if pt, ok := s.buildLiveFallbackDailyMetricPoint(ctx); ok {
			points = append(points, pt)
		}
	}
	return points, nil
}

func (s *Store) buildLiveFallbackDailyMetricPoint(ctx context.Context) (DailyMetricPoint, bool) {
	_ = s.RecordDailyMetrics(ctx)
	ov, oerr := s.GetOverview(ctx)
	if oerr != nil || ov == nil {
		return DailyMetricPoint{}, false
	}
	score := 100
	if sc, _ := s.GetScorecards(ctx); sc != nil {
		score = sc.OrgScore
	}
	return DailyMetricPoint{
		Date:             time.Now().UTC().Format("2006-01-02"),
		TotalApps:        ov.TotalApps,
		TotalHosts:       ov.TotalHosts,
		TotalProcesses:   ov.TotalProcesses,
		EOLProcesses:     ov.EOLProcesses,
		EOLHosts:         ov.EOLHosts,
		ShadowProcesses:  ov.ShadowProcesses,
		UniqueCVEs:       ov.UniqueCVEs,
		KEVCount:         ov.KEVCount,
		ExploitableCVEs:  ov.ExploitableCVEs,
		ExpiredCerts:     ov.ExpiredCerts,
		ExpiringCerts:    ov.ExpiringCerts,
		HighRiskLicenses: ov.HighRiskLicenses,
		AvgHygieneScore:  score,
		CriticalCVEs:     ov.SeverityCounts["CRITICAL"],
		PostureFindings:  ov.PostureFindings,
	}, true
}

func normalizeExecutiveDiffRange(fromParam, toParam, rangeParam string) string {
	rng := strings.ToLower(strings.TrimSpace(rangeParam))
	if rng == "7d" || rng == "30d" {
		return rng
	}
	if strings.TrimSpace(fromParam) != "" || strings.TrimSpace(toParam) != "" {
		return "custom"
	}
	return "30d"
}

func selectExecutiveDiffWindow(points []DailyMetricPoint, fromParam, toParam, rng string) (DailyMetricPoint, DailyMetricPoint) {
	if len(points) == 0 {
		return DailyMetricPoint{}, DailyMetricPoint{}
	}
	toIdx := findExecutiveDiffToIndex(points, strings.TrimSpace(toParam))
	fromIdx := findExecutiveDiffFromIndex(points, toIdx, strings.TrimSpace(fromParam), rng)
	return points[fromIdx], points[toIdx]
}

func findExecutiveDiffToIndex(points []DailyMetricPoint, toParam string) int {
	toIdx := len(points) - 1
	if toParam == "" {
		return toIdx
	}
	for i := len(points) - 1; i >= 0; i-- {
		if points[i].Date <= toParam {
			return i
		}
	}
	return toIdx
}

func findExecutiveDiffFromIndex(points []DailyMetricPoint, toIdx int, fromParam, rng string) int {
	targetStart := fromParam
	if targetStart == "" {
		lookbackDays := 30
		if rng == "7d" {
			lookbackDays = 7
		}
		tEnd, perr := time.Parse("2006-01-02", points[toIdx].Date)
		if perr != nil {
			return 0
		}
		targetStart = tEnd.AddDate(0, 0, -lookbackDays).Format("2006-01-02")
	}
	for i := 0; i <= toIdx; i++ {
		if points[i].Date >= targetStart {
			return i
		}
	}
	return 0
}

func dailyMetricToDiffSnapshot(p DailyMetricPoint) ExecutiveDiffSnapshot {
	return ExecutiveDiffSnapshot{
		Date:             p.Date,
		OrgScore:         p.AvgHygieneScore,
		HygieneScore:     p.AvgHygieneScore,
		OrgGrade:         gradeForScore(p.AvgHygieneScore),
		TotalApps:        p.TotalApps,
		TotalHosts:       p.TotalHosts,
		TotalProcesses:   p.TotalProcesses,
		KEVCount:         p.KEVCount,
		UniqueCVEs:       p.UniqueCVEs,
		CriticalCVEs:     p.CriticalCVEs,
		ExploitableCVEs:  p.ExploitableCVEs,
		EOLProcesses:     p.EOLProcesses,
		EOLHosts:         p.EOLHosts,
		ShadowProcesses:  p.ShadowProcesses,
		ExpiredCerts:     p.ExpiredCerts,
		ExpiringCerts:    p.ExpiringCerts,
		HighRiskLicenses: p.HighRiskLicenses,
		PostureFindings:  p.PostureFindings,
	}
}

func computeExecutiveDiffDeltas(fromS, toS ExecutiveDiffSnapshot) ExecutiveDiffDeltas {
	return ExecutiveDiffDeltas{
		OrgScore:         toS.OrgScore - fromS.OrgScore,
		HygieneScore:     toS.HygieneScore - fromS.HygieneScore,
		KEVCount:         toS.KEVCount - fromS.KEVCount,
		CriticalCVEs:     toS.CriticalCVEs - fromS.CriticalCVEs,
		UniqueCVEs:       toS.UniqueCVEs - fromS.UniqueCVEs,
		EOLProcesses:     toS.EOLProcesses - fromS.EOLProcesses,
		EOLHosts:         toS.EOLHosts - fromS.EOLHosts,
		PostureFindings:  toS.PostureFindings - fromS.PostureFindings,
		TotalApps:        toS.TotalApps - fromS.TotalApps,
		TotalHosts:       toS.TotalHosts - fromS.TotalHosts,
		ShadowProcesses:  toS.ShadowProcesses - fromS.ShadowProcesses,
		HighRiskLicenses: toS.HighRiskLicenses - fromS.HighRiskLicenses,
		ExpiringCerts:    (toS.ExpiredCerts + toS.ExpiringCerts) - (fromS.ExpiredCerts + fromS.ExpiringCerts),
	}
}

func classifyDeltaTrend(delta int, higherIsBetter bool) string {
	if delta == 0 {
		return "unchanged"
	}
	if (delta > 0) == higherIsBetter {
		return "improved"
	}
	return "regressed"
}

func buildExecutiveDiffMetrics(fromS, toS ExecutiveDiffSnapshot, deltas ExecutiveDiffDeltas) []ExecutiveDiffMetric {
	return []ExecutiveDiffMetric{
		{Key: "hygiene_score", Label: "Org Hygiene Score", FromValue: fromS.HygieneScore, ToValue: toS.HygieneScore, Delta: deltas.HygieneScore, Trend: classifyDeltaTrend(deltas.HygieneScore, true)},
		{Key: "kev_count", Label: "Active CISA KEVs", FromValue: fromS.KEVCount, ToValue: toS.KEVCount, Delta: deltas.KEVCount, Trend: classifyDeltaTrend(deltas.KEVCount, false)},
		{Key: "critical_cves", Label: "Critical CVEs", FromValue: fromS.CriticalCVEs, ToValue: toS.CriticalCVEs, Delta: deltas.CriticalCVEs, Trend: classifyDeltaTrend(deltas.CriticalCVEs, false)},
		{Key: "eol_processes", Label: "EOL Runtimes", FromValue: fromS.EOLProcesses, ToValue: toS.EOLProcesses, Delta: deltas.EOLProcesses, Trend: classifyDeltaTrend(deltas.EOLProcesses, false)},
		{Key: "eol_hosts", Label: "EOL Hosts", FromValue: fromS.EOLHosts, ToValue: toS.EOLHosts, Delta: deltas.EOLHosts, Trend: classifyDeltaTrend(deltas.EOLHosts, false)},
		{Key: "posture_findings", Label: "Posture Findings", FromValue: fromS.PostureFindings, ToValue: toS.PostureFindings, Delta: deltas.PostureFindings, Trend: classifyDeltaTrend(deltas.PostureFindings, false)},
		{Key: "total_apps", Label: "Total Applications", FromValue: fromS.TotalApps, ToValue: toS.TotalApps, Delta: deltas.TotalApps, Trend: "unchanged"},
		{Key: "total_hosts", Label: "Total Hosts", FromValue: fromS.TotalHosts, ToValue: toS.TotalHosts, Delta: deltas.TotalHosts, Trend: "unchanged"},
	}
}

func classifyExecutiveOverallTrend(deltas ExecutiveDiffDeltas) string {
	riskDelta := deltas.KEVCount*5 + deltas.CriticalCVEs*2 + deltas.EOLProcesses + deltas.EOLHosts + deltas.PostureFindings
	switch {
	case deltas.HygieneScore > 0 || (deltas.HygieneScore == 0 && riskDelta < 0):
		return "improved"
	case deltas.HygieneScore < 0 || (deltas.HygieneScore == 0 && riskDelta > 0):
		return "regressed"
	default:
		return "unchanged"
	}
}

// WriteExecutiveDiffCSV renders an ExecutiveDiffResponse as a downloadable CSV report.
func WriteExecutiveDiffCSV(w io.Writer, diff *ExecutiveDiffResponse) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"metric", "label", "from_date", "from_value", "to_date", "to_value", "delta", "trend"}); err != nil {
		return err
	}
	if diff != nil {
		for _, m := range diff.Metrics {
			if err := cw.Write([]string{
				sanitizeCSVCell(m.Key),
				sanitizeCSVCell(m.Label),
				sanitizeCSVCell(diff.FromDate),
				strconv.Itoa(m.FromValue),
				sanitizeCSVCell(diff.ToDate),
				strconv.Itoa(m.ToValue),
				fmt.Sprintf("%+d", m.Delta),
				sanitizeCSVCell(m.Trend),
			}); err != nil {
				return err
			}
		}
	}
	cw.Flush()
	return cw.Error()
}

// RenderExecutiveDiffHTML generates a standalone print-to-PDF HTML Executive Time-Travel Diff Report.
func RenderExecutiveDiffHTML(diff *ExecutiveDiffResponse) string {
	if diff == nil {
		diff = &ExecutiveDiffResponse{OverallTrend: "unchanged"}
	}
	trendClass := "pill-neutral"
	switch diff.OverallTrend {
	case "improved":
		trendClass = "pill-ok"
	case "regressed":
		trendClass = "pill-crit"
	}
	var sb strings.Builder
	sb.WriteString(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Karon Executive Fleet Time-Travel Diff Report</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 32px; background: #f8fafc; line-height: 1.5; }
  .sheet { max-width: 980px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 36px 40px; box-shadow: 0 4px 20px rgba(15,23,42,0.06); }
  .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 16px; margin-bottom: 24px; }
  h1 { margin: 0; font-size: 22px; letter-spacing: -0.02em; }
  .sub { color: #475569; font-size: 13px; margin-top: 4px; }
  .headline { background: #f1f5f9; border-left: 4px solid #4f46e5; padding: 12px 16px; border-radius: 6px; font-size: 13.5px; margin-bottom: 20px; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }
  .kpi { border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px; background: #f8fafc; }
  .kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #64748b; font-weight: 600; }
  .kpi-val { font-size: 22px; font-weight: 700; margin-top: 4px; color: #0f172a; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 12px; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #e2e8f0; }
  th { background: #f1f5f9; font-weight: 600; color: #334155; text-transform: uppercase; font-size: 11px; }
  .pill { display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; text-transform: uppercase; }
  .pill-ok { background: #d1fae5; color: #065f46; }
  .pill-crit { background: #ffe4e6; color: #9f1239; }
  .pill-neutral { background: #e2e8f0; color: #334155; }
  .print-btn { background: #4f46e5; color: #fff; border: 0; border-radius: 6px; padding: 8px 14px; font-weight: 600; cursor: pointer; font-size: 12px; }
  @media print { body { background: #fff; padding: 0; } .sheet { border: 0; box-shadow: none; padding: 0; } .no-print { display: none; } }
</style>
</head>
<body>
<div class="sheet">
  <div class="header">
    <div>
      <h1>Karon Executive Fleet Time-Travel Diff</h1>
      <div class="sub">Window: ` + html.EscapeString(diff.FromDate) + ` &rarr; ` + html.EscapeString(diff.ToDate) + ` · Generated ` + html.EscapeString(diff.GeneratedAt) + `</div>
    </div>
    <div style="text-align:right">
      <span class="pill ` + trendClass + `">Trend: ` + html.EscapeString(diff.OverallTrend) + `</span>
      <div class="no-print" style="margin-top:8px"><button class="print-btn" onclick="window.print()">Print / Save as PDF</button></div>
    </div>
  </div>
  <div class="headline">` + html.EscapeString(diff.Headline) + `</div>
  <div class="kpis">
    <div class="kpi"><div class="kpi-label">Hygiene Score Delta</div><div class="kpi-val">` + fmt.Sprintf("%+d pts", diff.Deltas.HygieneScore) + `</div></div>
    <div class="kpi"><div class="kpi-label">CISA KEV Delta</div><div class="kpi-val">` + fmt.Sprintf("%+d", diff.Deltas.KEVCount) + `</div></div>
    <div class="kpi"><div class="kpi-label">Critical CVE Delta</div><div class="kpi-val">` + fmt.Sprintf("%+d", diff.Deltas.CriticalCVEs) + `</div></div>
    <div class="kpi"><div class="kpi-label">EOL Runtimes Delta</div><div class="kpi-val">` + fmt.Sprintf("%+d", diff.Deltas.EOLProcesses) + `</div></div>
  </div>
  <table>
    <thead><tr><th>Metric</th><th>` + html.EscapeString(diff.FromDate) + `</th><th>` + html.EscapeString(diff.ToDate) + `</th><th>Delta</th><th>Trend</th></tr></thead>
    <tbody>`)
	for _, m := range diff.Metrics {
		pc := "pill-neutral"
		if m.Trend == "improved" {
			pc = "pill-ok"
		} else if m.Trend == "regressed" {
			pc = "pill-crit"
		}
		fmt.Fprintf(&sb, `<tr><td><strong>%s</strong></td><td>%d</td><td>%d</td><td>%+d</td><td><span class="pill %s">%s</span></td></tr>`,
			html.EscapeString(m.Label), m.FromValue, m.ToValue, m.Delta, pc, html.EscapeString(m.Trend))
	}
	sb.WriteString(`</tbody></table></div></body></html>`)
	return sb.String()
}
