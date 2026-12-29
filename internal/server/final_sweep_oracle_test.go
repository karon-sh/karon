package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
	"unicode/utf8"
	"pgregory.net/rapid"
)

// TestFinalSweepOracle_RemediationAutofixAndConnectors verifies:
// 1. BuildDeterministicBrief excludes VEX-suppressed CVEs/targets, picks the highest FixedVersion,
//    handles nil detail safely, and generates valid Go commands for ecosystem="golang" & "V1.2.3".
// 2. GenerateOrgRenovatePreset compares versions semantically (1.10.0 > 1.9.0, never lexicographically!).
// 3. Connectors: TeamsConfig/PagerDutyConfig.Enabled() ignores blank map values; PagerDuty skips
//    per-target VEX-suppressed KEVs; truncateForTicket preserves valid UTF-8; JQL escapes quotes.
func TestFinalSweepOracle_RemediationAutofixAndConnectors(t *testing.T) {
	t.Parallel()
	// 1. BuildDeterministicBrief nil safety & VEX suppression & highest fix version.
	if b := BuildDeterministicBrief(nil); b == nil || b.RiskScore != 0 {
		t.Fatalf("BuildDeterministicBrief(nil) unexpected: %+v", b)
	}
	brief := BuildDeterministicBrief(&AppDetailResponse{
		App: AppSummary{ID: "app::prod", Name: "app", Environment: "prod"},
		Vulnerabilities: []VulnerabilitySummary{
			{
				ID: "CVE-2021-44228", Severity: "CRITICAL", IsKEV: true, IsSuppressed: true,
				BlastRadius: []VulnImpactTarget{{AppID: "app::prod", PackageName: "log4j", InstalledVersion: "2.14.1", FixedVersion: "2.17.1", Ecosystem: "maven", VEXStatus: "not_affected"}},
			},
			{
				ID: "CVE-2026-0002", Severity: "HIGH",
				BlastRadius: []VulnImpactTarget{
					{AppID: "app::prod", PackageName: "pkg-a", InstalledVersion: "1.0.0", FixedVersion: "1.9.0", Ecosystem: "golang"},
					{AppID: "app::prod", PackageName: "pkg-a", InstalledVersion: "1.0.0", FixedVersion: "1.10.0", Ecosystem: "golang"},
				},
			},
		},
	})
	if brief.RiskRating == "CRITICAL" || len(brief.Steps) != 1 {
		t.Fatalf("suppressed KEV leaked into remediation brief: rating=%s steps=%d", brief.RiskRating, len(brief.Steps))
	}
	if !strings.Contains(brief.Steps[0].Title, "1.10.0") {
		t.Fatalf("expected highest fix version 1.10.0 (not 1.9.0), got title=%q", brief.Steps[0].Title)
	}
	if !strings.HasPrefix(brief.Steps[0].Command, "go get ") {
		t.Fatalf("expected golang upgrade command 'go get ...', got %q", brief.Steps[0].Command)
	}
	if cmd := upgradeCommandForPackage("golang", "example.com/mod", "V1.2.3"); strings.Contains(cmd, "vV1.2.3") {
		t.Fatalf("uppercase V version produced invalid 'vV1.2.3': %q", cmd)
	}

	// 2. GenerateOrgRenovatePreset semantic version comparison (1.10.0 > 1.9.0).
	ctx := context.Background()
	st, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, pair := range []struct {
		app, inst, fix string
	}{
		{"svc-old", "1.0.0", "1.10.0"},
		{"svc-new", "1.1.0", "1.9.0"},
	} {
		_, err := st.IngestSnapshot(ctx, &model.Snapshot{
			SchemaVersion: "1.0", AgentID: "ag-" + pair.app, CollectedAt: time.Now().UTC(),
			App:  model.AppMeta{Name: pair.app, Environment: "prod", Team: "core"},
			Host: model.HostInfo{Hostname: pair.app, MachineID: "m-" + pair.app, OS: "linux"},
			SBOM: model.CycloneDXBOM{BOMFormat: "CycloneDX", SpecVersion: "1.5", Components: []model.CycloneDXComponent{
				{Type: "library", Name: "acme-lib", Version: pair.inst, PURL: "pkg:npm/acme-lib@" + pair.inst,
					Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "npm"}}},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.UpsertVulnerability(ctx, model.VulnerabilityRecord{
			ID: "CVE-2026-" + pair.app, Severity: "CRITICAL", CVSSScore: 9.8,
			PURL: "pkg:npm/acme-lib@" + pair.inst, Ecosystem: "npm", PackageName: "acme-lib",
			InstalledVersion: pair.inst, FixedVersion: pair.fix, Source: "osv.dev",
		}); err != nil {
			t.Fatal(err)
		}
	}
	preset, _, err := st.GenerateOrgRenovatePreset(ctx, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	foundPin := ""
	for _, r := range preset.PackageRules {
		if len(r.MatchPackageNames) == 1 && r.MatchPackageNames[0] == "acme-lib" {
			foundPin = r.AllowedVersions
		}
	}
	if foundPin != ">=1.10.0" {
		t.Fatalf("Renovate preset picked lexicographic pin %q instead of semantic >=1.10.0!", foundPin)
	}

	// 3. Connectors: blank team map values must NOT report Enabled() == true; truncateForTicket UTF-8 safety.
	if (TeamsConfig{TeamWebhooks: map[string]string{"core": "   "}}).Enabled() {
		t.Fatal("TeamsConfig with only blank webhook value reported Enabled()=true")
	}
	if (PagerDutyConfig{TeamRoutingKeys: map[string]string{"core": "  "}}).Enabled() {
		t.Fatal("PagerDutyConfig with only blank routing key reported Enabled()=true")
	}
	rapid.Check(t, func(rt *rapid.T) {
		parts := rapid.SliceOfN(rapid.SampledFrom([]string{"a", "é", "中", "🔒"}), 0, 20).Draw(rt, "parts")
		s := strings.Join(parts, "")
		maxLen := rapid.IntRange(-2, 25).Draw(rt, "maxLen")
		out := truncateForTicket(s, maxLen)
		if !utf8.ValidString(out) {
			rt.Fatalf("truncateForTicket(%q, %d) produced invalid UTF-8: %q", s, maxLen, out)
		}
	})
}

// TestFinalSweepOracle_EPSSFederationAndURLValidation verifies:
// 1. EPSS FetchBatch rejects NaN / Inf / out-of-range (<0 or >1) probabilities and tolerates nil receiver.
// 2. IngestEnclaveRollup rejects malformed non-empty GeneratedAt timestamps (no replay-window bypass).
// 3. validateHTTPURL rejects empty-hostname URLs like "https://:443/path".
// 4. verifiedClientCertInfo handles nil SerialNumber without panicking.
// 5. RenderBackstageCatalogYAML handles blank runtime entries without panicking.
// 6. GlobalSearch produces deterministic IncidentBriefMarkdown across calls.
func TestFinalSweepOracle_EPSSFederationAndURLValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. EPSS rejects NaN / Inf / >1 / <0 and nil receiver doesn't panic.
	var nilEPSS *EPSSClient
	if res, err := nilEPSS.FetchBatch(ctx, nil, []string{"CVE-2026-0001"}); err != nil || len(res) != 0 {
		t.Fatalf("nil EPSSClient failed: res=%v err=%v", res, err)
	}
	epss := NewEPSSClient()
	epss.baseURL = "https://epss.mock.test"
	httpCli := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			body := `{"data":[
				{"cve":"CVE-2026-1001","epss":"NaN","percentile":"0.5"},
				{"cve":"CVE-2026-1002","epss":"1.5","percentile":"0.5"},
				{"cve":"CVE-2026-1003","epss":"-0.2","percentile":"0.5"},
				{"cve":"CVE-2026-1004","epss":"0.42","percentile":"0.91"}
			]}`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		}),
	}
	scores, err := epss.FetchBatch(ctx, httpCli, []string{"CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003", "CVE-2026-1004"})
	if err != nil {
		t.Fatal(err)
	}
	if _, bad1 := scores["CVE-2026-1001"]; bad1 || math.IsNaN(scores["CVE-2026-1001"].Score) {
		t.Fatalf("NaN EPSS score accepted: %+v", scores)
	}
	if _, bad2 := scores["CVE-2026-1002"]; bad2 {
		t.Fatalf(">1.0 EPSS score accepted: %+v", scores)
	}
	if _, bad3 := scores["CVE-2026-1003"]; bad3 {
		t.Fatalf("<0.0 EPSS score accepted: %+v", scores)
	}
	if scores["CVE-2026-1004"].Score != 0.42 {
		t.Fatalf("valid EPSS score lost: %+v", scores)
	}

	// 2. Federation replay check must reject malformed GeneratedAt timestamps!
	st, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.IngestEnclaveRollup(ctx, &EnclaveRollupBundle{
		EnclaveID:   "pci-eu",
		GeneratedAt: "not-a-valid-rfc3339-timestamp",
	}, []byte(`{}`)); err == nil {
		t.Fatal("REPLAY BYPASS: malformed GeneratedAt silently skipped ±15m replay check!")
	}

	// 3. validateHTTPURL must reject empty hostname like https://:443/hook.
	if err := validateHTTPURL("https://:443/hook"); err == nil {
		t.Fatal("validateHTTPURL accepted empty hostname https://:443/hook")
	}

	// 4. verifiedClientCertInfo must not panic when SerialNumber is nil and CN/SANs are empty.
	req := &http.Request{
		TLS: &tls.ConnectionState{
			VerifiedChains:   [][]*x509.Certificate{{{}}},
			PeerCertificates: []*x509.Certificate{{NotAfter: time.Now().UTC().Add(time.Hour)}},
		},
	}
	if _, _, ok := verifiedClientCertInfo(req); !ok {
		t.Fatal("expected verifiedClientCertInfo to succeed without panic")
	}

	// 5. RenderExecutiveBriefingHTML / buildSlackDigestFromData nil safety.
	if htmlOut := RenderExecutiveBriefingHTML(nil); htmlOut == "" {
		t.Fatal("RenderExecutiveBriefingHTML(nil) returned empty")
	}
	if sd := buildSlackDigestFromData(false, nil, nil, nil, nil); sd == nil {
		t.Fatal("buildSlackDigestFromData(nil) returned nil")
	}

	// 6. MCP resolveAppForMCP must respect RBAC team scope when multiple apps match substring!
	for _, pair := range []struct{ name, team string }{
		{"billing-core", "team-alpha"},
		{"billing-core-v2", "team-beta"},
	} {
		if _, err := st.IngestSnapshot(ctx, &model.Snapshot{
			SchemaVersion: "1.0", AgentID: "ag-" + pair.name, CollectedAt: time.Now().UTC(),
			App:  model.AppMeta{Name: pair.name, Environment: "prod", Team: pair.team},
			Host: model.HostInfo{Hostname: pair.name, MachineID: "m-" + pair.name, OS: "linux"},
			Processes: []model.ProcessInfo{{PID: 1, Name: "node", Runtime: "nodejs", RuntimeVersion: "20.11.0"}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	srv := NewServerWithOptions(st, NewCVEEnricher(st), ServerOptions{})
	accBeta := buildAccessContext("team_member", []string{"team-beta"}, true, false)
	outText, isErr := srv.executeMCPTool(ctx, "karon_get_app_context", map[string]any{"app_id": "billing-core"}, accBeta)
	if isErr {
		t.Fatalf("MCP karon_get_app_context denied team-beta its own matching app because team-alpha's app sorted first: %s", outText)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(outText), &parsed); err == nil {
		if appMap, ok := parsed["app"].(map[string]any); ok && appMap["team"] != "team-beta" {
			t.Fatalf("MCP leaked cross-team app: %+v", appMap)
		}
	}

	// 7. GlobalSearch deterministic IncidentBriefMarkdown across repeated calls.
	r1, err := st.GlobalSearch(ctx, "billing")
	if err != nil {
		t.Fatal(err)
	}
	r2, err := st.GlobalSearch(ctx, "billing")
	if err != nil {
		t.Fatal(err)
	}
	stripGen := func(md string) string {
		lines := strings.Split(md, "\n")
		var kept []string
		for _, l := range lines {
			if !strings.HasPrefix(l, "- **Generated**:") {
				kept = append(kept, l)
			}
		}
		return strings.Join(kept, "\n")
	}
	if stripGen(r1.IncidentBriefMarkdown) != stripGen(r2.IncidentBriefMarkdown) {
		t.Fatalf("non-deterministic GlobalSearch IncidentBriefMarkdown:\n%s\nvs\n%s", r1.IncidentBriefMarkdown, r2.IncidentBriefMarkdown)
	}

	// 8. MCP karon://renovate-preset.json denies anonymous and team_member with empty AllowedTeams.
	accEmpty := buildAccessContext("team_member", nil, true, false)
	if _, err := srv.readMCPResource(ctx, "karon://renovate-preset.json", accEmpty); err == nil {
		t.Fatal("MCP karon://renovate-preset.json leaked org-wide preset to team_member with empty AllowedTeams")
	}
	accAnon := AccessContext{Role: "anonymous"}
	if _, err := srv.readMCPResource(ctx, "karon://renovate-preset.json", accAnon); err == nil {
		t.Fatal("MCP karon://renovate-preset.json leaked org-wide preset to anonymous caller")
	}

	// 9. RenderBackstageCatalogYAML handles whitespace-only runtimes without panicking.
	if _, err := st.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-ws-rt", CollectedAt: time.Now().UTC(),
		App:       model.AppMeta{Name: "ws-rt-app", Environment: "prod", Team: "team-gamma"},
		Host:      model.HostInfo{Hostname: "ws-rt-host", MachineID: "m-ws-rt", OS: "linux"},
		Processes: []model.ProcessInfo{{PID: 2, Name: "custom", Runtime: "   ", RuntimeVersion: "   "}},
	}); err != nil {
		t.Fatal(err)
	}
	yamlOut, err := st.RenderBackstageCatalogYAML(ctx, "ws-rt-app::prod")
	if err != nil || !strings.Contains(yamlOut, "name: ws-rt-app") {
		t.Fatalf("RenderBackstageCatalogYAML failed: err=%v out=%s", err, yamlOut)
	}

	// 10. JQL string escaping prevents quote/backslash breakout.
	if esc := escapeJQLString(`a" OR 1=1 -- \`); esc != `a\" OR 1=1 -- \\` {
		t.Fatalf("escapeJQLString failed: got %q", esc)
	}

	// 11. BuildOTLPPayload nil store guard.
	if payload, err := BuildOTLPPayload(ctx, nil, time.Now().UTC()); err == nil || payload != nil {
		t.Fatalf("BuildOTLPPayload(nil store) should error cleanly, got payload=%v err=%v", payload, err)
	}

	// 12. Real SQLite-backed per-target VEX suppression across Scorecards, ServiceNow, PagerDuty, and Topology.
	for _, appName := range []string{"vex-safe-app", "vex-exposed-app"} {
		if _, err := st.IngestSnapshot(ctx, &model.Snapshot{
			SchemaVersion: "1.0", AgentID: "ag-" + appName, CollectedAt: time.Now().UTC(),
			App:  model.AppMeta{Name: appName, Environment: "prod", Team: "team-" + appName},
			Host: model.HostInfo{Hostname: appName, MachineID: "m-" + appName, OS: "linux"},
			SBOM: model.CycloneDXBOM{BOMFormat: "CycloneDX", SpecVersion: "1.5", Components: []model.CycloneDXComponent{
				{Type: "library", Name: "shared-kev-lib", Version: "1.0.0", PURL: "pkg:npm/shared-kev-lib@1.0.0",
					Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "npm"}}},
			}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID: "CVE-2026-9999", Severity: "CRITICAL", CVSSScore: 9.8, IsKEV: true,
		PURL: "pkg:npm/shared-kev-lib@1.0.0", Ecosystem: "npm", PackageName: "shared-kev-lib",
		InstalledVersion: "1.0.0", FixedVersion: "1.0.1", Source: "osv.dev",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertVEXStatement(ctx, VEXStatement{
		CVEID: "CVE-2026-9999", AppID: "vex-safe-app::prod", Status: "not_affected",
		Justification: "vulnerable_code_not_in_execute_path", Author: "secops",
	}); err != nil {
		t.Fatal(err)
	}
	scorecards, err := st.computeTeamScorecards(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, sc := range scorecards {
		if sc.Team == "team-vex-safe-app" && sc.KEVCount != 0 {
			t.Fatalf("per-target VEX-suppressed KEV leaked into team-vex-safe-app scorecard: %+v", sc)
		}
		if sc.Team == "team-vex-exposed-app" && sc.KEVCount == 0 {
			t.Fatalf("unsuppressed KEV missing from team-vex-exposed-app scorecard: %+v", sc)
		}
	}
	pd, err := st.BuildPagerDutyPreview(ctx, PagerDutyConfig{RoutingKey: "rk-1"})
	if err != nil {
		t.Fatal(err)
	}
	pdExposed := false
	for _, ev := range pd.Events {
		dk, _ := ev["dedup_key"].(string)
		if strings.Contains(dk, "vex-safe-app") {
			t.Fatalf("per-target VEX-suppressed KEV leaked into PagerDuty preview: %+v", ev)
		}
		if strings.Contains(dk, "vex-exposed-app") {
			pdExposed = true
		}
	}
	if !pdExposed {
		t.Fatalf("unsuppressed KEV missing from PagerDuty preview: %+v", pd.Events)
	}
	sn, err := st.BuildServiceNowPreview(ctx, ServiceNowConfig{InstanceURL: "https://example.service-now.com"})
	if err != nil {
		t.Fatal(err)
	}
	snExposed := false
	for _, inc := range sn.Incidents {
		cid, _ := inc["correlation_id"].(string)
		if strings.Contains(cid, "vex-safe-app") {
			t.Fatalf("per-target VEX-suppressed KEV leaked into ServiceNow preview: %+v", inc)
		}
		if strings.Contains(cid, "vex-exposed-app") {
			snExposed = true
		}
	}
	if !snExposed {
		t.Fatalf("unsuppressed KEV missing from ServiceNow preview: %+v", sn.Incidents)
	}
	topo, err := st.GetServiceTopology(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range topo.Nodes {
		if n.ID == "vex-safe-app::prod" && n.KEVCount != 0 {
			t.Fatalf("per-target VEX-suppressed KEV leaked into topology node KEVCount: %+v", n)
		}
		if n.ID == "vex-exposed-app::prod" && n.KEVCount == 0 {
			t.Fatalf("unsuppressed KEV missing from topology node KEVCount: %+v", n)
		}
	}
}
