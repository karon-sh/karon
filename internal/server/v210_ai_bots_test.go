package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func signSlackTestRequest(secret string, ts int64, body []byte) (string, string) {
	tsStr := strconv.FormatInt(ts, 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:" + tsStr + ":"))
	mac.Write(body)
	return tsStr, "v0=" + hex.EncodeToString(mac.Sum(nil))
}

func signTeamsTestRequest(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "HMAC " + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func seedBotTestFixture(t *testing.T, store *Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()

	// Team A (checkout) Linux host with:
	// - CONFIRMED LOADED KEV CVE-2026-9001 on pkg-loaded (with internet exposure -> Tier-1 Urgent)
	// - Unloaded CVE-2026-9002 on pkg-unloaded across 3 snapshots over 10 days (candidate for VEX draft)
	// - Canary secrets & IPv4/IPv6 addresses planted in host IPs, cmdlines, and posture findings
	// - AI inference runtime (ollama) + ML-BOM model + unsafe-ml-pickle finding
	makeTeamASnap := func(collectedAt time.Time, includeExtraComp bool) *model.Snapshot {
		comps := []model.CycloneDXComponent{
			compLicLoaded("library", "log4j-core", "2.14.1", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "maven", "/opt/checkout", "native", "Apache-2.0"),
			compLic("library", "unused-xml-parser", "1.0.0", "pkg:maven/com.example/unused-xml-parser@1.0.0", "maven", "/opt/checkout", "native", "Apache-2.0"),
			{
				BOMRef:  "ml:llama3-q4",
				Type:    "machine-learning-model",
				Name:    "llama3-8b.pkl",
				Version: "1.0",
				PURL:    "pkg:generic/llama3-8b.pkl@1.0",
				Properties: []model.CycloneDXProperty{
					{Name: "karon:app", Value: "checkout-api"},
					{Name: "karon:source_dir", Value: "/opt/checkout"},
					{Name: "karon:ecosystem", Value: "ml-bom"},
				},
			},
		}
		if includeExtraComp {
			comps = append(comps, compLic("library", "new-audit-lib", "2.0.0", "pkg:maven/com.example/new-audit-lib@2.0.0", "maven", "/opt/checkout", "native", "AGPL-3.0-only"))
		}
		return &model.Snapshot{
			AgentID:     "agent-checkout-01",
			CollectedAt: collectedAt,
			Host: model.HostInfo{
				MachineID:   "host-checkout-01",
				Hostname:    "checkout-prod-01",
				OS:          "linux",
				OSName:      "Ubuntu",
				OSVersion:   "22.04",
				Platform:    "vm",
				IPAddresses: []string{"10.42.88.19", "2001:db8:cafe::42"},
			},
			App: model.AppMeta{
				Name:        "checkout-api",
				Environment: "prod",
				Team:        "checkout",
				Owner:       "checkout-lead",
				Criticality: "tier-1",
				Tags:        map[string]string{"internet-facing": "true"},
			},
			Processes: []model.ProcessInfo{
				{
					PID:            101,
					Name:           "java",
					Cmdline:        "java -Ddb.password=CANARY_SUPER_SECRET_999 -Dapi_key=sk-canary1234567890abcdef -jar /opt/checkout/app.jar --bind 10.42.88.19",
					ServedDir:      "/opt/checkout",
					Runtime:        "java",
					RuntimeVersion: "17.0.10",
					Exposure:       "internet-exposed",
					ListeningPorts: []uint32{8080},
					GitRepo:        "https://github.com/acme/checkout-api",
					GitCommit:      "abc1234",
				},
				{
					PID:            102,
					Name:           "ollama",
					Cmdline:        "ollama serve --token=ghp_CANARYGITHUBTOKEN1234567890",
					ServedDir:      "/opt/checkout",
					Runtime:        "ollama",
					RuntimeVersion: "0.3.12",
					Framework:      "Ollama",
					Exposure:       "network-exposed",
					ListeningPorts: []uint32{11434},
				},
			},
			SecurityFindings: []model.SecurityFinding{
				{
					CheckID:     "unsafe-ml-pickle",
					Severity:    "HIGH",
					Title:       "Unsafe pickle model on 10.42.88.19",
					Detail:      "Found llama3-8b.pkl loaded via token=CANARY_FINDING_SECRET at 2001:db8:cafe::42",
					Remediation: "Convert pickle weights to SafeTensors.",
					ServedDir:   "/opt/checkout",
				},
			},
			SBOM: model.CycloneDXBOM{
				BOMFormat:   "CycloneDX",
				SpecVersion: "1.5",
				Components:  comps,
			},
		}
	}

	// 3 snapshots spanning 10 days for checkout-api (triggering SBOM diff + unloaded VEX observation window)
	for _, snap := range []*model.Snapshot{
		makeTeamASnap(now.Add(-10*24*time.Hour), false),
		makeTeamASnap(now.Add(-5*24*time.Hour), false),
		makeTeamASnap(now, true),
	} {
		if _, err := store.IngestSnapshot(ctx, snap); err != nil {
			t.Fatalf("IngestSnapshot Team A: %v", err)
		}
	}

	// Team B (payments) internal host with CONFIRMED LOADED internal CVE-2026-9001
	teamBSnap := &model.Snapshot{
		AgentID:     "agent-payments-01",
		CollectedAt: now,
		Host: model.HostInfo{
			MachineID:   "host-payments-01",
			Hostname:    "payments-prod-01",
			OS:          "linux",
			OSName:      "Ubuntu",
			OSVersion:   "22.04",
			Platform:    "vm",
			IPAddresses: []string{"10.99.1.77"},
		},
		App: model.AppMeta{
			Name:        "payments-ledger",
			Environment: "prod",
			Team:        "payments",
			Owner:       "payments-lead",
			Criticality: "tier-1",
		},
		Processes: []model.ProcessInfo{
			{
				PID:            201,
				Name:           "java",
				Cmdline:        "java -Dsecret=PAYMENTS_CANARY_XYZ -jar /opt/payments/ledger.jar",
				ServedDir:      "/opt/payments",
				Runtime:        "java",
				RuntimeVersion: "17.0.10",
				Exposure:       "local-only",
				GitRepo:        "https://gitlab.com/acme/payments-ledger",
			},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat:   "CycloneDX",
			SpecVersion: "1.5",
			Components: []model.CycloneDXComponent{
				compLicLoaded("library", "log4j-core", "2.14.1", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "maven", "/opt/payments", "native", "Apache-2.0"),
			},
		},
	}
	if _, err := store.IngestSnapshot(ctx, teamBSnap); err != nil {
		t.Fatalf("IngestSnapshot Team B: %v", err)
	}

	// Insert CVEs:
	// 1) CVE-2026-9001: CRITICAL + CISA KEV on log4j-core@2.14.1 (CONFIRMED LOADED on both checkout-api [internet] and payments-ledger [internal])
	// 2) CVE-2026-9002: HIGH on unused-xml-parser@1.0.0 (ON-DISK ONLY on checkout-api across 10 days / 3 snapshots)
	nowStr := now.Format(time.RFC3339)
	_, err := store.exec(ctx, `
		INSERT INTO vulnerabilities (id, aliases_json, severity, cvss_score, summary, details, references_json, published_at, source, is_kev, epss_score, epss_percentile, updated_at)
		VALUES
			('CVE-2026-9001', '[]', 'CRITICAL', 10.0, 'RCE in log4j-core (seen at 10.42.88.19 with password=CANARY_VULN_PW)', '', '[]', ?, 'osv.dev', 1, 0.97, 0.99, ?),
			('CVE-2026-9002', '[]', 'HIGH', 7.5, 'Unloaded XML parser DoS', '', '[]', ?, 'osv.dev', 0, 0.05, 0.40, ?)
	`, nowStr, nowStr, nowStr, nowStr)
	if err != nil {
		t.Fatalf("insert vulns: %v", err)
	}
	_, err = store.exec(ctx, `
		INSERT INTO component_vulnerabilities (purl, ecosystem, package_name, installed_version, vuln_id, fixed_version)
		VALUES
			('pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', 'maven', 'log4j-core', '2.14.1', 'CVE-2026-9001', '2.17.1'),
			('pkg:maven/com.example/unused-xml-parser@1.0.0', 'maven', 'unused-xml-parser', '1.0.0', 'CVE-2026-9002', '1.2.0')
	`)
	if err != nil {
		t.Fatalf("insert comp vulns: %v", err)
	}
}

func assertNoCanaryLeaks(t *testing.T, label, payload string) {
	t.Helper()
	forbidden := []string{
		"10.42.88.19",
		"10.99.1.77",
		"2001:db8:cafe::42",
		"CANARY_SUPER_SECRET_999",
		"sk-canary1234567890abcdef",
		"ghp_CANARYGITHUBTOKEN1234567890",
		"CANARY_FINDING_SECRET",
		"CANARY_VULN_PW",
		"PAYMENTS_CANARY_XYZ",
	}
	for _, needle := range forbidden {
		if strings.Contains(payload, needle) {
			t.Fatalf("%s leaked forbidden canary %q in output:\n%s", label, needle, payload)
		}
	}
}

// TestMCPv200RuntimeTruthExpansion verifies AC-MCP-01..04.
func TestMCPv200RuntimeTruthExpansion(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()
	seedBotTestFixture(t, store)

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{})
	defer srv.Close()

	callMCP := func(body, role string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if role != "" {
			req.Header.Set("X-Karon-Demo-Role", role)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// AC-MCP-01: tools/list includes all 14 tools (10 existing + 4 new) with valid inputSchema.
	recList := callMCP(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, "")
	if recList.Code != http.StatusOK {
		t.Fatalf("tools/list HTTP %d", recList.Code)
	}
	var listResp struct {
		Result struct {
			Tools []mcpToolDef `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(recList.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	if len(listResp.Result.Tools) != 14 {
		t.Fatalf("expected 14 MCP tools, got %d", len(listResp.Result.Tools))
	}
	byName := map[string]mcpToolDef{}
	for _, td := range listResp.Result.Tools {
		byName[td.Name] = td
	}
	for _, want := range []string{"karon_get_top_fixes", "karon_get_loaded_cves", "karon_get_sbom_diff", "karon_get_ai_mlbom"} {
		td, ok := byName[want]
		if !ok {
			t.Fatalf("missing new MCP tool %s", want)
		}
		if td.InputSchema["type"] != "object" {
			t.Fatalf("tool %s missing object inputSchema: %+v", want, td.InputSchema)
		}
	}

	// AC-MCP-02 & AC-MCP-03: Call all 4 new tools as admin + verify sanitization & data fidelity.
	for _, tc := range []struct {
		name      string
		args      string
		mustMatch []string
	}{
		{"karon_get_top_fixes", `{"limit":5,"env":"prod"}`, []string{"log4j-core", "confirmed_loaded_eliminated"}},
		{"karon_get_loaded_cves", `{"kev_only":true}`, []string{"CVE-2026-9001", "confirmed_loaded_count", "on_disk_only_count"}},
		{"karon_get_sbom_diff", `{"app_id":"checkout-api::prod"}`, []string{"new-audit-lib", "AGPL-3.0-only"}},
		{"karon_get_ai_mlbom", `{"app_id":"checkout-api::prod"}`, []string{"Ollama", "llama3-8b.pkl", "unsafe-ml-pickle"}},
	} {
		rec := callMCP(fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, tc.name, tc.args), "")
		body := rec.Body.String()
		if rec.Code != http.StatusOK || strings.Contains(body, `"isError":true`) {
			t.Fatalf("tool %s failed: code=%d body=%s", tc.name, rec.Code, body)
		}
		assertNoCanaryLeaks(t, "MCP:"+tc.name, body)
		for _, m := range tc.mustMatch {
			if !strings.Contains(body, m) {
				t.Fatalf("tool %s missing %q in %s", tc.name, m, body)
			}
		}
	}

	// Verify karon_get_loaded_cves splits confirmed_loaded vs on_disk_only accurately.
	recLoadedAll := callMCP(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"karon_get_loaded_cves","arguments":{"app_id":"checkout-api::prod"}}}`, "")
	var rpcOut struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	_ = json.Unmarshal(recLoadedAll.Body.Bytes(), &rpcOut)
	var loadedPayload struct {
		ConfirmedLoadedCount int      `json:"confirmed_loaded_count"`
		OnDiskOnlyCount      int      `json:"on_disk_only_count"`
		OnDiskOnlyCVEIDs     []string `json:"on_disk_only_cve_ids"`
	}
	_ = json.Unmarshal([]byte(rpcOut.Result.Content[0].Text), &loadedPayload)
	if loadedPayload.ConfirmedLoadedCount != 1 || loadedPayload.OnDiskOnlyCount != 1 {
		t.Fatalf("expected 1 confirmed_loaded and 1 on_disk_only, got %+v", loadedPayload)
	}

	// AC-MCP-02: RBAC isolation on new MCP tools (team:checkout cannot see payments-ledger or request team=payments).
	recDeniedTeam := callMCP(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"karon_get_top_fixes","arguments":{"team":"payments"}}}`, "team:checkout")
	if !strings.Contains(recDeniedTeam.Body.String(), `"isError":true`) {
		t.Fatalf("expected cross-team karon_get_top_fixes error, got %s", recDeniedTeam.Body.String())
	}
	recScopedLoaded := callMCP(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"karon_get_loaded_cves","arguments":{}}}`, "team:checkout")
	if strings.Contains(recScopedLoaded.Body.String(), "payments-ledger") {
		t.Fatalf("karon_get_loaded_cves leaked payments-ledger to team:checkout")
	}
	recDeniedDiff := callMCP(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"karon_get_sbom_diff","arguments":{"app_id":"payments-ledger::prod"}}}`, "team:checkout")
	if !strings.Contains(recDeniedDiff.Body.String(), `"isError":true`) {
		t.Fatalf("expected cross-team karon_get_sbom_diff denial, got %s", recDeniedDiff.Body.String())
	}

	// AC-MCP-04: AuditLogger recorded action "mcp.tool.call" for every tools/call invocation.
	events := srv.audit.List("mcp.tool.call", 50, true)
	if len(events) < 6 {
		t.Fatalf("expected >=6 mcp.tool.call audit events, got %d", len(events))
	}
	if err := VerifyAuditChain(srv.audit.List("", 500, true)); err != nil {
		t.Fatalf("audit chain broken: %v", err)
	}
}

// TestBYOLLMClientGuardrailsAndStatus verifies BYO-LLM default-off, SSRF/IMDS blocking, sanitization, and /api/v1/bots/status.
func TestBYOLLMClientGuardrailsAndStatus(t *testing.T) {
	t.Parallel()
	// Disabled by default
	disabled := NewBotLLMClient(BotLLMConfig{})
	if disabled.Enabled() {
		t.Fatal("expected BYO-LLM disabled by default")
	}
	if _, err := disabled.ChatCompletion(context.Background(), "sys", "usr"); err == nil {
		t.Fatal("expected error when BYO-LLM is disabled")
	}

	// SSRF / IMDS IP checks: IMDS ALWAYS blocked even with AllowPrivateNet=true
	for _, tc := range []struct {
		ip          string
		allowPriv   bool
		wantBlocked bool
	}{
		{"169.254.169.254", false, true},
		{"169.254.169.254", true, true},
		{"fd00:ec2::254", true, true},
		{"fe80::1", true, true},
		{"127.0.0.1", false, true},
		{"127.0.0.1", true, false},
		{"10.0.0.5", false, true},
		{"10.0.0.5", true, false},
	} {
		got := isBlockedLLMIP(net.ParseIP(tc.ip), tc.allowPriv)
		if got != tc.wantBlocked {
			t.Fatalf("isBlockedLLMIP(%s, allowPriv=%v) = %v, want %v", tc.ip, tc.allowPriv, got, tc.wantBlocked)
		}
	}

	// Mock OpenAI-compatible server verifies prompt sanitization
	var capturedBody string
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		capturedBody = string(raw)
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("unexpected LLM path %s", r.URL.Path)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"choices": []map[string]any{
				{"message": map[string]string{"content": "Upgrade cleanly and verify unit tests."}},
			},
		})
	}))
	defer mockLLM.Close()

	client := NewBotLLMClient(BotLLMConfig{
		BaseURL:         mockLLM.URL,
		Model:           "llama3.1",
		AllowPrivateNet: true,
		HTTPClient:      mockLLM.Client(),
	})
	// Bare JWT redaction (without Bearer or token= prefix, including base64url trailing '-')
	bareJWT := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkNhbmFyeV9KV1QifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5-"
	sanitizedJWT := sanitizeBotText("Leaked credential " + bareJWT + " in trace")
	if strings.Contains(sanitizedJWT, "eyJhbGciOiJIUzI1NiIs") || strings.Contains(sanitizedJWT, "SflKxwRJSMeKKF2") {
		t.Fatalf("sanitizeBotText failed to redact bare JWT: %s", sanitizedJWT)
	}
	if !strings.Contains(sanitizedJWT, "[REDACTED_JWT]") {
		t.Fatalf("expected [REDACTED_JWT] placeholder in %s", sanitizedJWT)
	}

	out, err := client.ChatCompletion(context.Background(), "sys", "Check host 10.42.88.19 with password=CANARY_SUPER_SECRET_999 and jwt "+bareJWT)
	if err != nil {
		t.Fatalf("ChatCompletion: %v", err)
	}
	if !strings.Contains(out, "Upgrade cleanly") {
		t.Fatalf("unexpected completion: %s", out)
	}
	assertNoCanaryLeaks(t, "LLMOutboundPrompt", capturedBody)
	if strings.Contains(capturedBody, "eyJhbGciOiJIUzI1NiIs") || strings.Contains(capturedBody, "SflKxwRJSMeKKF2") {
		t.Fatalf("LLMOutboundPrompt leaked bare JWT: %s", capturedBody)
	}

	// GET /api/v1/bots/status exposes non-secret status only
	store, _ := OpenStore(":memory:")
	defer store.Close()
	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		BotLLM: BotLLMConfig{BaseURL: mockLLM.URL, Model: "llama3.1", APIKey: "sk-SUPER_SECRET_DO_NOT_EXPOSE"},
		PRBot:  PRBotConfig{AllowedRepos: []string{"acme/checkout-api", "acme/*"}, MaxOpenPRs: 4},
		SOCBot: SOCBotConfig{SlackSigningSecret: "slack-secret-hidden", TeamsHMACSecret: "teams-secret-hidden"},
		Git:    GitConfig{GitHubToken: "ghp_HIDDEN_TOKEN_1234567890123456"},
	})
	defer srv.Close()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/bots/status", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("bots/status HTTP %d: %s", rec.Code, rec.Body.String())
	}
	bodyStr := rec.Body.String()
	for _, secret := range []string{"sk-SUPER_SECRET", "slack-secret-hidden", "teams-secret-hidden", "ghp_HIDDEN_TOKEN"} {
		if strings.Contains(bodyStr, secret) {
			t.Fatalf("/api/v1/bots/status leaked secret %q", secret)
		}
	}
	var st BotStatusResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if !st.LLMEnabled || st.LLMModel != "llama3.1" || !st.PRBotEnabled || !st.SlackBotEnabled || !st.TeamsBotEnabled || st.AllowedReposCount != 2 {
		t.Fatalf("unexpected BotStatusResponse: %+v", st)
	}
}

// TestPRBotDeterministicPatchersAndLiveAdapters verifies AC-PR-01..05.
func TestPRBotDeterministicPatchersAndLiveAdapters(t *testing.T) {
	t.Parallel()
	// AC-PR-01: Deterministic patchers for all 6 manifest formats.
	cases := []struct {
		path       string
		content    string
		pkg        string
		curVer     string
		targetVer  string
		wantSubstr string
	}{
		{"go.mod", "module example.com/app\n\nrequire (\n\tgolang.org/x/net v0.17.0\n)\n", "golang.org/x/net", "0.17.0", "0.25.0", "golang.org/x/net v0.25.0"},
		{"package.json", "{\n  \"dependencies\": {\n    \"lodash\": \"^4.17.15\"\n  }\n}\n", "lodash", "4.17.15", "4.17.21", "\"lodash\": \"^4.17.21\""},
		{"pom.xml", "<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>", "org.apache.logging.log4j:log4j-core", "2.14.1", "2.17.1", "<version>2.17.1</version>"},
		{"requirements.txt", "flask==2.2.0\nrequests==2.28.0\n", "requests", "2.28.0", "2.32.3", "requests==2.32.3"},
		{"pyproject.toml", "[project]\ndependencies = [\n  \"urllib3>=1.26.5\",\n]\n", "urllib3", "1.26.5", "2.2.2", "\"urllib3>=2.2.2\""},
		{"Dockerfile", "FROM node:18.12-alpine AS build\nWORKDIR /app\n", "node", "18.12-alpine", "20.15-alpine", "FROM node:20.15-alpine"},
	}
	for _, tc := range cases {
		patched, diff, changed := patchManifestDeterministic(tc.path, tc.content, tc.pkg, tc.curVer, tc.targetVer)
		if !changed {
			t.Fatalf("patcher %s did not report changed=true", tc.path)
		}
		if !strings.Contains(patched, tc.wantSubstr) {
			t.Fatalf("patcher %s missing %q in:\n%s", tc.path, tc.wantSubstr, patched)
		}
		if !strings.Contains(diff, "--- a/"+tc.path) || !strings.Contains(diff, "+++ b/"+tc.path) {
			t.Fatalf("patcher %s produced invalid unified diff:\n%s", tc.path, diff)
		}
	}

	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()
	seedBotTestFixture(t, store)

	// AC-PR-02: Mock GitHub & GitLab HTTP servers verifying branch creation, commit, PR/MR creation, and idempotent re-run.
	var mu sync.Mutex
	ghBranches := map[string]bool{"main": true}
	ghOpenPRs := map[string]int{} // branch -> PR number
	ghPRCreatedCount := 0
	ghPRUpdatedCount := 0

	mockGH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/checkout-api":
			writeJSON(w, http.StatusOK, map[string]string{"default_branch": "main"})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/checkout-api/git/ref/heads/main":
			writeJSON(w, http.StatusOK, map[string]any{"object": map[string]string{"sha": "deadbeef01"}})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/checkout-api/git/refs":
			var body struct {
				Ref string `json:"ref"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			br := strings.TrimPrefix(body.Ref, "refs/heads/")
			if ghBranches[br] {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"message": "Reference already exists"})
				return
			}
			ghBranches[br] = true
			writeJSON(w, http.StatusCreated, map[string]string{"ref": body.Ref})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/acme/checkout-api/contents/"):
			pom := `<project><dependencies><dependency><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>`
			writeJSON(w, http.StatusOK, map[string]string{
				"sha":      "file-sha-1",
				"content":  base64.StdEncoding.EncodeToString([]byte(pom)),
				"encoding": "base64",
			})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/repos/acme/checkout-api/contents/"):
			writeJSON(w, http.StatusOK, map[string]any{"commit": map[string]string{"sha": "commit-sha-2"}})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/checkout-api/pulls":
			head := r.URL.Query().Get("head")
			br := strings.TrimPrefix(head, "acme:")
			if num, ok := ghOpenPRs[br]; ok {
				writeJSON(w, http.StatusOK, []map[string]any{
					{"number": num, "html_url": fmt.Sprintf("https://github.com/acme/checkout-api/pull/%d", num)},
				})
				return
			}
			writeJSON(w, http.StatusOK, []map[string]any{})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/checkout-api/pulls":
			var body struct {
				Head string `json:"head"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			ghPRCreatedCount++
			num := 100 + ghPRCreatedCount
			ghOpenPRs[body.Head] = num
			writeJSON(w, http.StatusCreated, map[string]any{
				"number":   num,
				"html_url": fmt.Sprintf("https://github.com/acme/checkout-api/pull/%d", num),
			})
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/repos/acme/checkout-api/pulls/"):
			ghPRUpdatedCount++
			writeJSON(w, http.StatusOK, map[string]any{"number": 101})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockGH.Close()

	glOpenMRs := map[string]int{}
	glMRCreated := 0
	glMRUpdated := 0
	mockGL := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/projects/acme/payments-ledger"):
			writeJSON(w, http.StatusOK, map[string]string{"default_branch": "main"})
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/repository/branches"):
			writeJSON(w, http.StatusCreated, map[string]string{"name": r.URL.Query().Get("branch")})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/repository/files/"):
			pom := `<project><dependencies><dependency><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>`
			writeJSON(w, http.StatusOK, map[string]string{"content": base64.StdEncoding.EncodeToString([]byte(pom))})
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/repository/commits"):
			writeJSON(w, http.StatusCreated, map[string]string{"id": "gl-commit-1"})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/merge_requests"):
			br := r.URL.Query().Get("source_branch")
			if iid, ok := glOpenMRs[br]; ok {
				writeJSON(w, http.StatusOK, []map[string]any{
					{"iid": iid, "web_url": fmt.Sprintf("https://gitlab.com/acme/payments-ledger/-/merge_requests/%d", iid)},
				})
				return
			}
			writeJSON(w, http.StatusOK, []map[string]any{})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/merge_requests"):
			var body struct {
				SourceBranch string `json:"source_branch"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			glMRCreated++
			glOpenMRs[body.SourceBranch] = 50 + glMRCreated
			writeJSON(w, http.StatusCreated, map[string]any{
				"iid":     50 + glMRCreated,
				"web_url": fmt.Sprintf("https://gitlab.com/acme/payments-ledger/-/merge_requests/%d", 50+glMRCreated),
			})
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/merge_requests/"):
			glMRUpdated++
			writeJSON(w, http.StatusOK, map[string]any{"iid": 51})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockGL.Close()

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		Git: GitConfig{
			GitHubToken:  "ghp_testtoken",
			GitHubAPIURL: mockGH.URL,
			GitLabToken:  "glpat-testtoken",
			GitLabAPIURL: mockGL.URL,
			HTTPClient:   &http.Client{Timeout: 5 * time.Second},
		},
		PRBot: PRBotConfig{
			AllowedRepos: []string{"acme/checkout-api", "acme/payments-ledger"},
			MaxOpenPRs:   2,
			Cooldown:     24 * time.Hour,
		},
	})
	defer srv.Close()

	postPR := func(payload, role string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/remediation/pr", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		if role != "" {
			req.Header.Set("X-Karon-Demo-Role", role)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// AC-PR-01 + AC-PR-05: Dry-run with manifest_content -> deterministic diff, zero Git writes, zero canary leaks.
	dryRec := postPR(`{
		"app_id": "checkout-api::prod",
		"package_name": "log4j-core",
		"current_version": "2.14.1",
		"target_version": "2.17.1",
		"cve_id": "CVE-2026-9001",
		"manifest_path": "pom.xml",
		"manifest_content": "<project><dependencies><dependency><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>",
		"dry_run": true
	}`, "")
	if dryRec.Code != http.StatusOK {
		t.Fatalf("dry-run HTTP %d: %s", dryRec.Code, dryRec.Body.String())
	}
	assertNoCanaryLeaks(t, "PRBotDryRun", dryRec.Body.String())
	var dryResp RemediationPRResponse
	_ = json.Unmarshal(dryRec.Body.Bytes(), &dryResp)
	if dryResp.Mode != "dry_run" || !dryResp.Patched || !dryResp.ConfirmedLoaded || !dryResp.HumanMergeRequired || !strings.Contains(dryResp.UnifiedDiff, "+<project>") {
		t.Fatalf("unexpected dry-run response: %+v", dryResp)
	}
	if ghPRCreatedCount != 0 {
		t.Fatalf("dry-run must make zero GitHub write calls")
	}

	// AC-PR-04: Read-only security_auditor receives 403 Forbidden + bot.pr.denied audit log.
	if rec := postPR(`{"app_id":"checkout-api::prod","package_name":"log4j-core","target_version":"2.17.1","dry_run":true}`, "security_auditor"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for security_auditor, got %d", rec.Code)
	}
	// Cross-team team_member receives 403 Forbidden.
	if rec := postPR(`{"app_id":"payments-ledger::prod","package_name":"log4j-core","target_version":"2.17.1","dry_run":true}`, "team:checkout"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-team member, got %d", rec.Code)
	}

	// AC-PR-03: Repo not in allowlist receives 403 Forbidden.
	if rec := postPR(`{"app_id":"checkout-api::prod","package_name":"log4j-core","target_version":"2.17.1","repo_url":"https://github.com/evil/unlisted-repo","dry_run":false}`, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unlisted repo, got %d: %s", rec.Code, rec.Body.String())
	}

	// AC-PR-02: Live GitHub PR creation with credentialed repo_url -> strips embedded credentials in response and bot_actions DB.
	liveGHReq := `{"app_id":"checkout-api::prod","package_name":"log4j-core","target_version":"2.17.1","cve_id":"CVE-2026-9001","repo_url":"https://deploy:SUPER_SECRET_GIT_PASS@github.com/acme/checkout-api","manifest_path":"pom.xml","dry_run":false}`
	ghRec1 := postPR(liveGHReq, "")
	if ghRec1.Code != http.StatusCreated {
		t.Fatalf("live GitHub PR #1 expected 201, got %d: %s", ghRec1.Code, ghRec1.Body.String())
	}
	assertNoCanaryLeaks(t, "PRBotLiveGH", ghRec1.Body.String())
	if strings.Contains(ghRec1.Body.String(), "SUPER_SECRET_GIT_PASS") {
		t.Fatalf("live GitHub PR response leaked embedded repo credentials: %s", ghRec1.Body.String())
	}
	var ghResp1 RemediationPRResponse
	_ = json.Unmarshal(ghRec1.Body.Bytes(), &ghResp1)
	if ghResp1.Mode != "live" || ghResp1.PRNumber != 101 || ghResp1.UpdatedExistingPR || ghResp1.RepoURL != "https://github.com/acme/checkout-api" {
		t.Fatalf("unexpected live GitHub PR #1 response: %+v", ghResp1)
	}
	var persistedRepoURL string
	if err := store.queryRow(context.Background(), `SELECT repo_url FROM bot_actions WHERE repo_slug = 'acme/checkout-api' AND pr_number = 101 LIMIT 1`).Scan(&persistedRepoURL); err != nil {
		t.Fatalf("query persisted bot_actions repo_url: %v", err)
	}
	if strings.Contains(persistedRepoURL, "SUPER_SECRET_GIT_PASS") || persistedRepoURL != "https://github.com/acme/checkout-api" {
		t.Fatalf("expected credential-stripped persisted repo_url, got %q", persistedRepoURL)
	}

	// Direct recordBotPRAction defense-in-depth check with token-only embedded credential URL.
	if err := store.recordBotPRAction(context.Background(), botActionRecord{
		ActionType:  "pr_bot",
		Provider:    "github",
		RepoURL:     "https://ghp_CANARYTOKEN1234567890123456@github.com/acme/token-check",
		RepoSlug:    "acme/token-check",
		AppID:       "checkout-api::prod",
		PackageName: "log4j-core",
		CVEID:       "CVE-2026-9001",
		Branch:      "karon/fix-token-check",
		PRURL:       "https://github.com/acme/token-check/pull/1",
		PRNumber:    1,
		Status:      "closed",
		Actor:       "test",
	}); err != nil {
		t.Fatalf("recordBotPRAction direct: %v", err)
	}
	var directRepoURL string
	if err := store.queryRow(context.Background(), `SELECT repo_url FROM bot_actions WHERE repo_slug = 'acme/token-check' LIMIT 1`).Scan(&directRepoURL); err != nil {
		t.Fatalf("query direct bot_actions repo_url: %v", err)
	}
	if strings.Contains(directRepoURL, "ghp_CANARYTOKEN") || directRepoURL != "https://github.com/acme/token-check" {
		t.Fatalf("expected credential-stripped direct repo_url, got %q", directRepoURL)
	}

	ghRec2 := postPR(liveGHReq, "")
	if ghRec2.Code != http.StatusOK {
		t.Fatalf("idempotent GitHub PR re-run expected 200, got %d: %s", ghRec2.Code, ghRec2.Body.String())
	}
	var ghResp2 RemediationPRResponse
	_ = json.Unmarshal(ghRec2.Body.Bytes(), &ghResp2)
	if !ghResp2.UpdatedExistingPR || ghPRCreatedCount != 1 || ghPRUpdatedCount != 1 {
		t.Fatalf("expected idempotent update (created=1, updated=1), got created=%d updated=%d resp=%+v", ghPRCreatedCount, ghPRUpdatedCount, ghResp2)
	}

	// AC-PR-02: Live GitLab MR creation + idempotent re-run.
	liveGLReq := `{"app_id":"payments-ledger::prod","package_name":"log4j-core","target_version":"2.17.1","cve_id":"CVE-2026-9001","manifest_path":"pom.xml","dry_run":false}`
	glRec1 := postPR(liveGLReq, "")
	if glRec1.Code != http.StatusCreated {
		t.Fatalf("live GitLab MR #1 expected 201, got %d: %s", glRec1.Code, glRec1.Body.String())
	}
	glRec2 := postPR(liveGLReq, "")
	if glRec2.Code != http.StatusOK || glMRCreated != 1 || glMRUpdated != 1 {
		t.Fatalf("expected idempotent GitLab MR update, got code=%d created=%d updated=%d", glRec2.Code, glMRCreated, glMRUpdated)
	}

	// AC-PR-04: Per-repo open-PR cap enforcement (MaxOpenPRs=2 on acme/checkout-api; 1 already open, 2nd succeeds, 3rd blocked with 429).
	rec2 := postPR(`{"app_id":"checkout-api::prod","package_name":"unused-xml-parser","target_version":"1.2.0","cve_id":"CVE-2026-9002","manifest_path":"pom.xml","dry_run":false}`, "")
	if rec2.Code != http.StatusCreated {
		t.Fatalf("2nd PR under cap expected 201, got %d: %s", rec2.Code, rec2.Body.String())
	}
	rec3 := postPR(`{"app_id":"checkout-api::prod","package_name":"third-pkg","target_version":"3.0.0","cve_id":"CVE-2026-9099","manifest_path":"pom.xml","dry_run":false}`, "")
	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd PR exceeding open-PR cap expected 429, got %d: %s", rec3.Code, rec3.Body.String())
	}

	// Verify audit trail recorded bot.pr.dry_run, bot.pr.opened, bot.pr.denied.
	for _, act := range []string{"bot.pr.dry_run", "bot.pr.opened", "bot.pr.denied"} {
		if len(srv.audit.List(act, 20, true)) == 0 {
			t.Fatalf("missing expected audit event action %q", act)
		}
	}
}

// TestSOCBotSlackTeamsInteractiveAndRBAC verifies AC-SOC-01..05.
func TestSOCBotSlackTeamsInteractiveAndRBAC(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()
	seedBotTestFixture(t, store)

	// AC-SOC-01: Deterministic intent parser offline tests.
	intentCases := []struct {
		text string
		kind socIntentKind
	}{
		{"@karon are we exposed to CVE-2026-9001?", intentCVE},
		{"/karon cve CVE-2026-9001", intentCVE},
		{"blast radius log4j-core", intentBlastRadius},
		{"top fixes checkout", intentTopFixes},
		{"attack paths checkout-api", intentAttackPaths},
		{"fix checkout-api::prod log4j-core 2.17.1", intentFix},
		{"draft-vex checkout-api::prod CVE-2026-9002", intentDraftVEX},
		{"draft incident CVE-2026-9001", intentDraftIncident},
		{"help", intentHelp},
	}
	for _, tc := range intentCases {
		got := parseSOCIntent(tc.text)
		if got.Kind != tc.kind {
			t.Fatalf("parseSOCIntent(%q) = %s, want %s", tc.text, got.Kind, tc.kind)
		}
	}

	const slackSecret = "test-slack-signing-secret"
	const teamsSecret = "test-teams-hmac-secret"

	var receivedWebhook bytes.Buffer
	mockSlackWebhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(&receivedWebhook, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer mockSlackWebhook.Close()

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		SOCBot: SOCBotConfig{
			SlackSigningSecret: slackSecret,
			SlackWebhookURL:    mockSlackWebhook.URL,
			TeamsHMACSecret:    teamsSecret,
			ChannelScopes:      ParseSOCChannelScopes("C_ADMIN=admin:*,C_CHECKOUT=team_member:checkout,C_AUDIT=security_auditor:*"),
			ConsoleBaseURL:     "https://karon.example.org",
			HTTPClient:         mockSlackWebhook.Client(),
		},
	})
	defer srv.Close()

	sendSlack := func(path, contentType string, body []byte, ts int64, sigOverride string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		req.Header.Set("Content-Type", contentType)
		tsStr, sig := signSlackTestRequest(slackSecret, ts, body)
		if sigOverride != "" {
			sig = sigOverride
		}
		req.Header.Set("X-Slack-Request-Timestamp", tsStr)
		req.Header.Set("X-Slack-Signature", sig)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	nowUnix := time.Now().UTC().Unix()

	// AC-SOC-03: Tampered signature and >5m expired timestamp rejected with 401.
	formBody := []byte(url.Values{"channel_id": {"C_ADMIN"}, "user_name": {"alice"}, "text": {"cve CVE-2026-9001"}}.Encode())
	if rec := sendSlack("/api/v1/bots/slack/commands", "application/x-www-form-urlencoded", formBody, nowUnix, "v0=deadbeef"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on tampered Slack signature, got %d", rec.Code)
	}
	if rec := sendSlack("/api/v1/bots/slack/commands", "application/x-www-form-urlencoded", formBody, nowUnix-600, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on expired Slack replay timestamp, got %d", rec.Code)
	}

	// Slack url_verification challenge works when properly signed.
	chalBody := []byte(`{"type":"url_verification","challenge":"karon-challenge-xyz"}`)
	chalRec := sendSlack("/api/v1/bots/slack/events", "application/json", chalBody, nowUnix, "")
	if chalRec.Code != http.StatusOK || !strings.Contains(chalRec.Body.String(), "karon-challenge-xyz") {
		t.Fatalf("Slack url_verification failed: code=%d body=%s", chalRec.Code, chalRec.Body.String())
	}

	// AC-SOC-04: Unmapped channel denied fail-closed with 403.
	unmappedBody := []byte(url.Values{"channel_id": {"C_UNMAPPED"}, "user_name": {"mallory"}, "text": {"cve CVE-2026-9001"}}.Encode())
	if rec := sendSlack("/api/v1/bots/slack/commands", "application/x-www-form-urlencoded", unmappedBody, nowUnix, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unmapped Slack channel, got %d", rec.Code)
	}

	// AC-SOC-02: Admin channel sees both Tier-1 Urgent (checkout-api internet-exposed) and Active In-Memory (payments-ledger internal), zero canary leaks.
	adminCmdRec := sendSlack("/api/v1/bots/slack/commands", "application/x-www-form-urlencoded", formBody, nowUnix, "")
	if adminCmdRec.Code != http.StatusOK {
		t.Fatalf("admin Slack command HTTP %d: %s", adminCmdRec.Code, adminCmdRec.Body.String())
	}
	assertNoCanaryLeaks(t, "SlackAdminCVE", adminCmdRec.Body.String())
	var adminBundle socResponseBundle
	_ = json.Unmarshal(adminCmdRec.Body.Bytes(), &adminBundle)
	if adminBundle.Stratification == nil || len(adminBundle.Stratification.Tier1Urgent) != 1 || len(adminBundle.Stratification.ActiveInMemory) != 1 {
		t.Fatalf("expected 1 Tier1Urgent + 1 ActiveInMemory, got %+v", adminBundle.Stratification)
	}

	// AC-SOC-04: Team-A (checkout) channel MUST NOT see Team-B (payments-ledger).
	checkoutBody := []byte(url.Values{"channel_id": {"C_CHECKOUT"}, "user_name": {"bob"}, "text": {"cve CVE-2026-9001"}}.Encode())
	checkoutRec := sendSlack("/api/v1/bots/slack/commands", "application/x-www-form-urlencoded", checkoutBody, nowUnix, "")
	if checkoutRec.Code != http.StatusOK {
		t.Fatalf("checkout Slack command HTTP %d: %s", checkoutRec.Code, checkoutRec.Body.String())
	}
	if strings.Contains(checkoutRec.Body.String(), "payments-ledger") {
		t.Fatalf("Team-A Slack channel leaked Team-B app payments-ledger: %s", checkoutRec.Body.String())
	}

	// Interactive Slack Fix buttons:
	// 1) karon_preview_pr -> dry-run diff returned
	makeInteraction := func(channelID, actionID string, val socButtonPayload) []byte {
		payloadJSON, _ := json.Marshal(map[string]any{
			"type":    "block_actions",
			"channel": map[string]string{"id": channelID},
			"user":    map[string]string{"id": "U1", "username": "soc-analyst"},
			"actions": []map[string]string{{"action_id": actionID, "value": encodeButtonValue(val)}},
		})
		return []byte(url.Values{"payload": {string(payloadJSON)}}.Encode())
	}

	prevBtnBody := makeInteraction("C_CHECKOUT", "karon_preview_pr", socButtonPayload{
		AppID: "checkout-api::prod", PackageName: "log4j-core", CurrentVersion: "2.14.1", TargetVersion: "2.17.1", CVEID: "CVE-2026-9001",
	})
	prevBtnRec := sendSlack("/api/v1/bots/slack/interactions", "application/x-www-form-urlencoded", prevBtnBody, nowUnix, "")
	if prevBtnRec.Code != http.StatusOK || !strings.Contains(prevBtnRec.Body.String(), "Dry-Run") {
		t.Fatalf("karon_preview_pr failed: code=%d body=%s", prevBtnRec.Code, prevBtnRec.Body.String())
	}
	assertNoCanaryLeaks(t, "SlackPreviewPR", prevBtnRec.Body.String())

	// 2) karon_open_pr denied on read-only security_auditor channel (C_AUDIT)
	openAuditBody := makeInteraction("C_AUDIT", "karon_open_pr", socButtonPayload{
		AppID: "checkout-api::prod", PackageName: "log4j-core", TargetVersion: "2.17.1", CVEID: "CVE-2026-9001",
	})
	if rec := sendSlack("/api/v1/bots/slack/interactions", "application/x-www-form-urlencoded", openAuditBody, nowUnix, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for karon_open_pr in read-only Slack channel, got %d", rec.Code)
	}

	// 3) karon_draft_vex creates fail-closed draft for unloaded CVE-2026-9002 and rejects CONFIRMED LOADED CVE-2026-9001 with 409!
	vexLoadedBody := makeInteraction("C_ADMIN", "karon_draft_vex", socButtonPayload{AppID: "checkout-api::prod", CVEID: "CVE-2026-9001"})
	if rec := sendSlack("/api/v1/bots/slack/interactions", "application/x-www-form-urlencoded", vexLoadedBody, nowUnix, ""); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for karon_draft_vex on CONFIRMED LOADED CVE, got %d: %s", rec.Code, rec.Body.String())
	}
	vexUnloadedBody := makeInteraction("C_ADMIN", "karon_draft_vex", socButtonPayload{AppID: "checkout-api::prod", CVEID: "CVE-2026-9002"})
	vexUnloadedRec := sendSlack("/api/v1/bots/slack/interactions", "application/x-www-form-urlencoded", vexUnloadedBody, nowUnix, "")
	if vexUnloadedRec.Code != http.StatusOK || !strings.Contains(vexUnloadedRec.Body.String(), "Fail-Closed") {
		t.Fatalf("karon_draft_vex unloaded failed: code=%d body=%s", vexUnloadedRec.Code, vexUnloadedRec.Body.String())
	}

	// 4) AC-SOC-05: karon_draft_incident reuses karon-cve-* / karon-app-* dedup labels & logs bot.soc.ticket_drafted.
	incBody := makeInteraction("C_ADMIN", "karon_draft_incident", socButtonPayload{AppID: "checkout-api::prod", CVEID: "CVE-2026-9001"})
	incRec := sendSlack("/api/v1/bots/slack/interactions", "application/x-www-form-urlencoded", incBody, nowUnix, "")
	if incRec.Code != http.StatusOK || !strings.Contains(incRec.Body.String(), "karon-cve-CVE-2026-9001") || !strings.Contains(incRec.Body.String(), "karon-app-checkout-api") {
		t.Fatalf("karon_draft_incident missing dedup labels: code=%d body=%s", incRec.Code, incRec.Body.String())
	}
	assertNoCanaryLeaks(t, "SlackIncidentDraft", incRec.Body.String())

	// 5) AC-SOC-03: MS Teams HMAC verification + Adaptive Card 1.4 response.
	teamsPayload := []byte(`{"channelId":"C_CHECKOUT","from":{"id":"t1","name":"Carol"},"text":"@karon cve CVE-2026-9001"}`)
	badTeamsReq := httptest.NewRequest(http.MethodPost, "/api/v1/bots/teams/events", bytes.NewReader(teamsPayload))
	badTeamsReq.Header.Set("Authorization", "HMAC invalid-sig")
	badTeamsRec := httptest.NewRecorder()
	srv.ServeHTTP(badTeamsRec, badTeamsReq)
	if badTeamsRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on invalid Teams HMAC, got %d", badTeamsRec.Code)
	}
	goodTeamsReq := httptest.NewRequest(http.MethodPost, "/api/v1/bots/teams/events", bytes.NewReader(teamsPayload))
	goodTeamsReq.Header.Set("Authorization", signTeamsTestRequest(teamsSecret, teamsPayload))
	goodTeamsRec := httptest.NewRecorder()
	srv.ServeHTTP(goodTeamsRec, goodTeamsReq)
	if goodTeamsRec.Code != http.StatusOK || !strings.Contains(goodTeamsRec.Body.String(), `"AdaptiveCard"`) || strings.Contains(goodTeamsRec.Body.String(), "payments-ledger") {
		t.Fatalf("unexpected Teams response: code=%d body=%s", goodTeamsRec.Code, goodTeamsRec.Body.String())
	}
	assertNoCanaryLeaks(t, "TeamsCard", goodTeamsRec.Body.String())

	// 6) Proactive Slack Test-Alert endpoint delivers Block Kit alert with interactive buttons to webhook.
	testAlertReq := httptest.NewRequest(http.MethodPost, "/api/v1/bots/slack/test-alert", strings.NewReader(`{"send":true}`))
	testAlertRec := httptest.NewRecorder()
	srv.ServeHTTP(testAlertRec, testAlertReq)
	if testAlertRec.Code != http.StatusOK {
		t.Fatalf("test-alert HTTP %d: %s", testAlertRec.Code, testAlertRec.Body.String())
	}
	var alertOut ProactiveKEVAlertResponse
	_ = json.Unmarshal(testAlertRec.Body.Bytes(), &alertOut)
	if !alertOut.Sent || alertOut.ConfirmedLoaded == 0 {
		t.Fatalf("expected sent=true and confirmed_loaded>0, got %+v", alertOut)
	}
	webhookStr := receivedWebhook.String()
	for _, btn := range []string{"karon_preview_pr", "karon_open_pr", "karon_draft_vex", "karon_draft_incident"} {
		if !strings.Contains(webhookStr, btn) {
			t.Fatalf("proactive KEV Slack alert missing interactive button %q: %s", btn, webhookStr)
		}
	}
	assertNoCanaryLeaks(t, "SlackProactiveAlert", webhookStr)

	// AC-SOC-05: Audit events recorded.
	for _, act := range []string{"bot.soc.query", "bot.soc.action", "bot.soc.ticket_drafted"} {
		if len(srv.audit.List(act, 20, true)) == 0 {
			t.Fatalf("missing expected audit event action %q", act)
		}
	}
}

// TestVEXDraftAssistantAndComplianceNotes verifies AC-VEX-01..04.
func TestVEXDraftAssistantAndComplianceNotes(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()
	seedBotTestFixture(t, store)

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		VEXDraftMinDays:      7,
		VEXDraftMinSnapshots: 3,
	})
	defer srv.Close()

	doReq := func(method, path, role, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if role != "" {
			req.Header.Set("X-Karon-Demo-Role", role)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// Capture baseline active VEX, OpenVEX export, overview, and policy outcomes BEFORE drafting.
	baseVEX, _ := store.ActiveVEXMap(context.Background())
	baseOpenVEX, _ := store.BuildOpenVEXDocument(context.Background())
	baseOv, _ := store.GetOverview(context.Background())

	// AC-VEX-02: Manual POST /api/v1/vex/drafts rejects CONFIRMED LOADED CVE-2026-9001 with 409 Conflict.
	loadedRec := doReq(http.MethodPost, "/api/v1/vex/drafts", "", `{"cve_id":"CVE-2026-9001","app_id":"checkout-api::prod"}`)
	if loadedRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for CONFIRMED LOADED CVE draft, got %d: %s", loadedRec.Code, loadedRec.Body.String())
	}

	// AC-VEX-02: Automatic unloaded scan generates draft ONLY for unloaded CVE-2026-9002 (NEVER CVE-2026-9001!).
	genRec := doReq(http.MethodPost, "/api/v1/vex/drafts/generate", "", `{}`)
	if genRec.Code != http.StatusOK {
		t.Fatalf("generate drafts HTTP %d: %s", genRec.Code, genRec.Body.String())
	}
	var genOut struct {
		GeneratedCount int        `json:"generated_count"`
		Drafts         []VEXDraft `json:"drafts"`
	}
	_ = json.Unmarshal(genRec.Body.Bytes(), &genOut)
	if genOut.GeneratedCount != 1 || genOut.Drafts[0].CVEID != "CVE-2026-9002" || genOut.Drafts[0].ApprovalState != "draft" {
		t.Fatalf("expected exactly 1 draft for unloaded CVE-2026-9002, got %+v", genOut)
	}
	draftID := genOut.Drafts[0].ID

	// AC-VEX-01: Generating drafts NEVER alters ActiveVEXMap, OpenVEX export, or overview counts!
	afterDraftVEX, _ := store.ActiveVEXMap(context.Background())
	afterDraftOpenVEX, _ := store.BuildOpenVEXDocument(context.Background())
	afterDraftOv, _ := store.GetOverview(context.Background())
	if len(afterDraftVEX) != len(baseVEX) || len(afterDraftOpenVEX.Statements) != len(baseOpenVEX.Statements) || afterDraftOv.UniqueCVEs != baseOv.UniqueCVEs {
		t.Fatalf("fail-closed violation: draft altered active VEX or counts (before=%d after=%d)", len(baseVEX), len(afterDraftVEX))
	}

	// AC-VEX-03: Approve enforces admin/appsec RBAC, rejects bot author, requires expires_at for risk_accepted.
	if rec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/vex/drafts/%d/approve", draftID), "security_auditor", `{}`); rec.Code != http.StatusForbidden {
		t.Fatalf("security_auditor approve expected 403, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/vex/drafts/%d/approve", draftID), "team:checkout", `{}`); rec.Code != http.StatusForbidden {
		t.Fatalf("team_member approve expected 403, got %d", rec.Code)
	}
	for _, botAuthor := range []string{
		"karon-bot",
		"karon-bot:auto",
		"karon-vex-assistant",
		"karon-soc-bot",
		"karon-soc-bot:slack",
		"karon-pr-bot",
		"karon-pr-bot:github",
		"karon-remediation-bot",
		"karon-custom-bot:v1",
		"karon-soc-bot-prod",
		"karon-pr-bot@acme.io",
		"bot",
	} {
		if !isBotAuthorName(botAuthor) {
			t.Fatalf("expected isBotAuthorName(%q) == true", botAuthor)
		}
		if rec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/vex/drafts/%d/approve", draftID), "", fmt.Sprintf(`{"author":%q}`, botAuthor)); rec.Code != http.StatusBadRequest {
			t.Fatalf("bot author %q approve expected 400, got %d: %s", botAuthor, rec.Code, rec.Body.String())
		}
	}
	for _, humanAuthor := range []string{"jane.appsec@acme.io", "secops@acme.io", "karon-admin@acme.io"} {
		if isBotAuthorName(humanAuthor) {
			t.Fatalf("expected isBotAuthorName(%q) == false for legitimate human identity", humanAuthor)
		}
	}
	if rec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/vex/drafts/%d/approve", draftID), "", `{"status":"risk_accepted","author":"secops@acme.io"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("risk_accepted without expires_at expected 400, got %d: %s", rec.Code, rec.Body.String())
	}

	// Human approval succeeds and promotes into active vex_statements with human author!
	appRec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/vex/drafts/%d/approve", draftID), "", `{"author":"jane.appsec@acme.io","review_note":"Verified unloaded via maps"}`)
	if appRec.Code != http.StatusOK {
		t.Fatalf("human approve expected 200, got %d: %s", appRec.Code, appRec.Body.String())
	}
	activeNow, _ := store.ActiveVEXMap(context.Background())
	st, ok := activeNow["CVE-2026-9002|checkout-api::prod"]
	if !ok || st.Status != "not_affected" || st.Author != "jane.appsec@acme.io" {
		t.Fatalf("expected promoted active VEX with human author, got %+v (ok=%v)", st, ok)
	}

	// Also test reject flow on a fresh draft.
	d2Rec := doReq(http.MethodPost, "/api/v1/vex/drafts", "", `{"cve_id":"CVE-2026-9999","app_id":"checkout-api::prod"}`)
	if d2Rec.Code != http.StatusCreated {
		t.Fatalf("create 2nd draft HTTP %d: %s", d2Rec.Code, d2Rec.Body.String())
	}
	var d2 VEXDraft
	_ = json.Unmarshal(d2Rec.Body.Bytes(), &d2)
	rejRec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/vex/drafts/%d/reject", d2.ID), "", `{"review_note":"Will patch instead"}`)
	if rejRec.Code != http.StatusOK || !strings.Contains(rejRec.Body.String(), `"approval_state":"rejected"`) {
		t.Fatalf("reject draft failed: code=%d body=%s", rejRec.Code, rejRec.Body.String())
	}

	for _, act := range []string{"bot.vex.draft_created", "bot.vex.draft_approved", "bot.vex.draft_rejected"} {
		if len(srv.audit.List(act, 20, true)) == 0 {
			t.Fatalf("missing expected VEX audit event %q", act)
		}
	}

	// AC-VEX-04: Compliance gap draft notes work 100% deterministically offline for all built-in frameworks with zero canary leaks.
	for _, fw := range []string{"dora", "pci-dss", "iso27001", "nis2", "soc2", "fca-pra", "eu-ai-act"} {
		rec := doReq(http.MethodGet, "/api/v1/compliance/draft-notes?framework="+fw, "", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("compliance draft-notes (%s) HTTP %d: %s", fw, rec.Code, rec.Body.String())
		}
		assertNoCanaryLeaks(t, "ComplianceDraftNotes:"+fw, rec.Body.String())
		var notesOut ComplianceDraftNotesResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &notesOut); err != nil {
			t.Fatalf("decode compliance draft-notes (%s): %v", fw, err)
		}
		if notesOut.Framework == "" || notesOut.Watermark == "" {
			t.Fatalf("unexpected compliance draft-notes (%s): %+v", fw, notesOut)
		}
	}

	// Fail-closed DB error check on VEX approval: if IsCVELoadedInApp errors, approval must return 500 and NOT promote VEX.
	errStore, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore errStore: %v", err)
	}
	defer errStore.Close()
	errSrv := NewServerWithOptions(errStore, NewCVEEnricher(errStore), ServerOptions{})
	defer errSrv.Close()
	draft, err := errStore.CreateVEXDraft(context.Background(), CreateVEXDraftRequest{
		CVEID:             "CVE-2026-9555",
		AppID:             "checkout-api::prod",
		ProposedVEXStatus: "not_affected",
	})
	if err != nil {
		t.Fatalf("CreateVEXDraft errStore: %v", err)
	}
	if _, err := errStore.exec(context.Background(), `DROP TABLE component_vulnerabilities`); err != nil {
		t.Fatalf("drop table for fail-closed test: %v", err)
	}
	failReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/vex/drafts/%d/approve", draft.ID), strings.NewReader(`{"author":"jane.appsec@acme.io"}`))
	failReq.Header.Set("Content-Type", "application/json")
	failRec := httptest.NewRecorder()
	errSrv.ServeHTTP(failRec, failReq)
	if failRec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 fail-closed on DB error during VEX approval, got %d: %s", failRec.Code, failRec.Body.String())
	}
	activeAfterErr, _ := errStore.ActiveVEXMap(context.Background())
	if _, promoted := activeAfterErr["CVE-2026-9555|checkout-api::prod"]; promoted {
		t.Fatalf("VEX statement must NOT be promoted when IsCVELoadedInApp fails")
	}
}

// TestSOCBotLiveSlackResponseURLAndAppMention verifies live Slack interactivity response_url delivery,
// strict hooks.slack.com SSRF protection, guardrail ephemeral replies, and async @karon chat.postMessage.
func TestSOCBotLiveSlackResponseURLAndAppMention(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()
	seedBotTestFixture(t, store)

	const slackSecret = "live-slack-test-secret"
	const botToken = "xoxb-test-bot-token-12345"

	// 1. Direct SSRF validation checks for response_url.
	for _, badURL := range []string{
		"",
		"http://169.254.169.254/latest/meta-data/",
		"https://evil.example/actions/123",
		"http://hooks.slack.com/actions/T1/B1/abc",
		"https://hooks.slack.com.evil.com/actions/T1/B1/abc",
		"https://user:pass@hooks.slack.com/actions/T1/B1/abc",
		"https://hooks.slack.com:8443/actions/T1/B1/abc",
		"file:///etc/passwd",
	} {
		if err := validateSlackResponseURL(badURL); err == nil {
			t.Fatalf("expected validateSlackResponseURL(%q) to fail", badURL)
		}
	}
	if err := validateSlackResponseURL("https://hooks.slack.com/actions/T001/B001/xyz"); err != nil {
		t.Fatalf("expected valid hooks.slack.com URL to pass, got: %v", err)
	}

	// Capture outbound response_url POSTs via an injectable RoundTripper (production validation still enforced!).
	type capturedCall struct {
		URL  string
		Body string
	}
	respURLCh := make(chan capturedCall, 10)
	var ssrfAttempts int
	var mu sync.Mutex

	mockRespClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			raw, _ := io.ReadAll(req.Body)
			if req.URL.Hostname() != "hooks.slack.com" {
				mu.Lock()
				ssrfAttempts++
				mu.Unlock()
			}
			respURLCh <- capturedCall{URL: req.URL.String(), Body: string(raw)}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("ok")),
				Header:     make(http.Header),
			}, nil
		}),
	}

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		PRBot: PRBotConfig{
			AllowedRepos: []string{"acme/*"},
		},
		SOCBot: SOCBotConfig{
			SlackSigningSecret: slackSecret,
			ChannelScopes:      ParseSOCChannelScopes("C_ADMIN=admin:*,C_CHECKOUT=team_member:checkout,C_AUDIT=security_auditor:*"),
			ConsoleBaseURL:     "https://karon.example.org",
			HTTPClient:         mockRespClient,
		},
	})
	defer srv.Close()

	sendInteraction := func(channelID, actionID, responseURL string, val socButtonPayload) *httptest.ResponseRecorder {
		payloadMap := map[string]any{
			"type":    "block_actions",
			"channel": map[string]string{"id": channelID},
			"user":    map[string]string{"id": "U1", "username": "secops-lead"},
			"actions": []map[string]string{{"action_id": actionID, "value": encodeButtonValue(val)}},
		}
		if responseURL != "" {
			payloadMap["response_url"] = responseURL
		}
		rawJSON, _ := json.Marshal(payloadMap)
		form := []byte(url.Values{"payload": {string(rawJSON)}}.Encode())
		req := httptest.NewRequest(http.MethodPost, "/api/v1/bots/slack/interactions", bytes.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		tsStr, sig := signSlackTestRequest(slackSecret, time.Now().UTC().Unix(), form)
		req.Header.Set("X-Slack-Request-Timestamp", tsStr)
		req.Header.Set("X-Slack-Signature", sig)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	waitCall := func(label string) capturedCall {
		t.Helper()
		select {
		case c := <-respURLCh:
			return c
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: timed out waiting for async response_url POST", label)
			return capturedCall{}
		}
	}

	// 2. SSRF rejection: untrusted response_url MUST NEVER be called!
	for _, evilURL := range []string{
		"http://169.254.169.254/latest/meta-data/iam/security-credentials/",
		"https://evil.example/steal",
	} {
		rec := sendInteraction("C_ADMIN", "karon_preview_pr", evilURL, socButtonPayload{
			AppID: "checkout-api::prod", PackageName: "log4j-core", CurrentVersion: "2.14.1", TargetVersion: "2.17.1", CVEID: "CVE-2026-9001",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 JSON body for preview even with ignored response_url, got %d", rec.Code)
		}
		// Refusal with evil response_url must preserve HTTP 409 and never call evilURL.
		recRefuse := sendInteraction("C_ADMIN", "karon_draft_vex", evilURL, socButtonPayload{
			AppID: "checkout-api::prod", CVEID: "CVE-2026-9001",
		})
		if recRefuse.Code != http.StatusConflict {
			t.Fatalf("expected 409 when response_url is untrusted (%s), got %d", evilURL, recRefuse.Code)
		}
	}
	time.Sleep(50 * time.Millisecond)
	select {
	case c := <-respURLCh:
		t.Fatalf("SSRF violation: untrusted response_url was called: %+v", c)
	default:
	}
	mu.Lock()
	if ssrfAttempts != 0 {
		t.Fatalf("expected 0 SSRF attempts, got %d", ssrfAttempts)
	}
	mu.Unlock()

	const validRespURL = "https://hooks.slack.com/actions/T001/B001/live-token"

	// 3. Valid response_url on karon_preview_pr -> HTTP 200 + async POST with replace_original=false, diff & verify cmd.
	prevRec := sendInteraction("C_CHECKOUT", "karon_preview_pr", validRespURL, socButtonPayload{
		AppID: "checkout-api::prod", PackageName: "log4j-core", CurrentVersion: "2.14.1", TargetVersion: "2.17.1", CVEID: "CVE-2026-9001",
	})
	if prevRec.Code != http.StatusOK {
		t.Fatalf("karon_preview_pr HTTP %d: %s", prevRec.Code, prevRec.Body.String())
	}
	prevCall := waitCall("karon_preview_pr")
	if prevCall.URL != validRespURL {
		t.Fatalf("unexpected response_url target: %s", prevCall.URL)
	}
	assertNoCanaryLeaks(t, "SlackResponseURL:preview_pr", prevCall.Body)
	var prevPayload map[string]any
	if err := json.Unmarshal([]byte(prevCall.Body), &prevPayload); err != nil {
		t.Fatalf("decode response_url payload: %v", err)
	}
	if prevPayload["response_type"] != "ephemeral" || prevPayload["replace_original"] != false {
		t.Fatalf("unexpected response_url envelope: %+v", prevPayload)
	}
	if !strings.Contains(prevCall.Body, "Unified Diff") || !strings.Contains(prevCall.Body, "Verification Command") {
		t.Fatalf("expected Unified Diff and Verification Command in preview blocks: %s", prevCall.Body)
	}

	// 4. Valid response_url on karon_open_pr with no Git token (mode=preview) -> shows unified diff + verification command cleanly.
	openPreviewRec := sendInteraction("C_ADMIN", "karon_open_pr", validRespURL, socButtonPayload{
		AppID: "checkout-api::prod", PackageName: "log4j-core", CurrentVersion: "2.14.1", TargetVersion: "2.17.1", CVEID: "CVE-2026-9001",
	})
	if openPreviewRec.Code != http.StatusOK {
		t.Fatalf("karon_open_pr (preview fallback) HTTP %d: %s", openPreviewRec.Code, openPreviewRec.Body.String())
	}
	openPreviewCall := waitCall("karon_open_pr:preview")
	assertNoCanaryLeaks(t, "SlackResponseURL:open_pr_preview", openPreviewCall.Body)
	if !strings.Contains(openPreviewCall.Body, "Unified Diff") || !strings.Contains(openPreviewCall.Body, "Verification Command") {
		t.Fatalf("expected unified diff and verification command on karon_open_pr preview mode: %s", openPreviewCall.Body)
	}

	// 5. Valid response_url on guardrailed refusals (409 CONFIRMED LOADED VEX & 403 read-only RBAC) -> HTTP 200 to Slack + clear ephemeral guardrail explanation.
	vexBlockedRec := sendInteraction("C_ADMIN", "karon_draft_vex", validRespURL, socButtonPayload{
		AppID: "checkout-api::prod", CVEID: "CVE-2026-9001",
	})
	if vexBlockedRec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 to Slack on response_url VEX guardrail block, got %d: %s", vexBlockedRec.Code, vexBlockedRec.Body.String())
	}
	vexBlockedCall := waitCall("karon_draft_vex:blocked")
	if !strings.Contains(vexBlockedCall.Body, "Blocked by Karon Guardrail") || !strings.Contains(vexBlockedCall.Body, `"response_type":"ephemeral"`) {
		t.Fatalf("expected ephemeral guardrail message for loaded VEX block, got: %s", vexBlockedCall.Body)
	}

	rbacBlockedRec := sendInteraction("C_AUDIT", "karon_open_pr", validRespURL, socButtonPayload{
		AppID: "checkout-api::prod", PackageName: "log4j-core", TargetVersion: "2.17.1", CVEID: "CVE-2026-9001",
	})
	if rbacBlockedRec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 to Slack on response_url RBAC block, got %d: %s", rbacBlockedRec.Code, rbacBlockedRec.Body.String())
	}
	rbacBlockedCall := waitCall("karon_open_pr:rbac_blocked")
	if !strings.Contains(rbacBlockedCall.Body, "Blocked by Karon Guardrail") || !strings.Contains(rbacBlockedCall.Body, "read-only") {
		t.Fatalf("expected ephemeral RBAC denial message, got: %s", rbacBlockedCall.Body)
	}

	// 6. handleSlackEvents app_mention -> posts async to mock SlackAPIBaseURL (/chat.postMessage) with Bearer token & thread_ts.
	type postMsgCapture struct {
		Path string
		Auth string
		Body string
	}
	postMsgCh := make(chan postMsgCapture, 2)
	mockSlackAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		postMsgCh <- postMsgCapture{
			Path: r.URL.Path,
			Auth: r.Header.Get("Authorization"),
			Body: string(raw),
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ts": "1700000001.000200"})
	}))
	defer mockSlackAPI.Close()

	srvMention := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		SOCBot: SOCBotConfig{
			SlackSigningSecret: slackSecret,
			SlackBotToken:      botToken,
			SlackAPIBaseURL:    mockSlackAPI.URL,
			ChannelScopes:      ParseSOCChannelScopes("C_ADMIN=admin:*"),
			HTTPClient:         mockSlackAPI.Client(),
		},
	})
	defer srvMention.Close()

	mentionBody := []byte(`{"type":"event_callback","event":{"type":"app_mention","channel":"C_ADMIN","user":"U_ALICE","text":"<@U_KARON> cve CVE-2026-9001","ts":"1700000000.000100"}}`)
	mentionReq := httptest.NewRequest(http.MethodPost, "/api/v1/bots/slack/events", bytes.NewReader(mentionBody))
	mentionReq.Header.Set("Content-Type", "application/json")
	mTS, mSig := signSlackTestRequest(slackSecret, time.Now().UTC().Unix(), mentionBody)
	mentionReq.Header.Set("X-Slack-Request-Timestamp", mTS)
	mentionReq.Header.Set("X-Slack-Signature", mSig)
	mentionRec := httptest.NewRecorder()
	srvMention.ServeHTTP(mentionRec, mentionReq)
	if mentionRec.Code != http.StatusOK {
		t.Fatalf("app_mention HTTP %d: %s", mentionRec.Code, mentionRec.Body.String())
	}

	select {
	case got := <-postMsgCh:
		if got.Path != "/chat.postMessage" {
			t.Fatalf("expected /chat.postMessage path, got %q", got.Path)
		}
		if got.Auth != "Bearer "+botToken {
			t.Fatalf("expected Authorization Bearer token, got %q", got.Auth)
		}
		assertNoCanaryLeaks(t, "SlackAppMentionPostMessage", got.Body)
		var posted struct {
			Channel  string           `json:"channel"`
			ThreadTS string           `json:"thread_ts"`
			Text     string           `json:"text"`
			Blocks   []map[string]any `json:"blocks"`
		}
		if err := json.Unmarshal([]byte(got.Body), &posted); err != nil {
			t.Fatalf("decode chat.postMessage body: %v", err)
		}
		if posted.Channel != "C_ADMIN" || posted.ThreadTS != "1700000000.000100" || !strings.Contains(posted.Text, "CVE-2026-9001") || len(posted.Blocks) < 3 {
			t.Fatalf("unexpected chat.postMessage payload: %+v", posted)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for async chat.postMessage from app_mention")
	}
}
