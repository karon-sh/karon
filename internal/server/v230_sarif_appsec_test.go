package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func seedV230AppSecFixture(t *testing.T, store *Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()

	// App 1 (payments): loaded HIGH CVE, CISA KEV, unloaded HIGH CVE, MEDIUM CVE, and posture findings containing canary IP & secret.
	_, err := store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-pay", CollectedAt: now,
		App:  model.AppMeta{Name: "checkout-api", Environment: "prod", Team: "payments", Criticality: "tier-1"},
		Host: model.HostInfo{Hostname: "pay-01", MachineID: "m-pay-01", OS: "linux", Platform: "aws"},
		Processes: []model.ProcessInfo{
			{PID: 1001, Name: "node", Runtime: "node", RuntimeVersion: "20.11.0", Exposure: "internet", ListeningPorts: []uint32{443}, ServedDir: "/srv/checkout-api"},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.6",
			Components: []model.CycloneDXComponent{
				{
					Type: "library", Name: "express", Version: "4.18.2", PURL: "pkg:npm/express@4.18.2",
					Properties: []model.CycloneDXProperty{
						{Name: "karon:ecosystem", Value: "npm"},
						{Name: "karon:source_dir", Value: "/srv/checkout-api"},
						{Name: "karon:loaded_in_memory", Value: "true"},
					},
				},
				{
					Type: "library", Name: "lodash", Version: "4.17.15", PURL: "pkg:npm/lodash@4.17.15",
					Properties: []model.CycloneDXProperty{
						{Name: "karon:ecosystem", Value: "npm"},
						{Name: "karon:source_dir", Value: "/srv/checkout-api"},
					},
				},
				{
					Type: "library", Name: "minimist", Version: "1.2.5", PURL: "pkg:npm/minimist@1.2.5",
					Properties: []model.CycloneDXProperty{
						{Name: "karon:ecosystem", Value: "npm"},
						{Name: "karon:source_dir", Value: "/srv/checkout-api"},
					},
				},
			},
		},
		SecurityFindings: []model.SecurityFinding{
			{
				CheckID: "ipv6-imds-egress", Severity: "CRITICAL",
				Title:       "AWS IPv6 IMDS reachable",
				Detail:      "Process reached fd00:ec2::254 from 10.42.88.19 with token ghp_1234567890abcdefghij123456",
				Remediation: "Disable IPv6 IMDS hop or enforce IMDSv2",
				PID:         1001, ProcessName: "node", ServedDir: "/srv/checkout-api",
			},
			{
				CheckID: "ecs-task-metadata-egress", Severity: "HIGH",
				Title:       "ECS task metadata endpoint exposed",
				Detail:      "Container can reach 169.254.170.2 with Bearer supersecretjwtvalue12345",
				Remediation: "Restrict outbound egress to ECS task metadata",
				PID:         1001, ProcessName: "node", ServedDir: "/srv/checkout-api",
			},
			{
				CheckID: "linux-ptrace-scope", Severity: "MEDIUM",
				Title:       "Permissive ptrace_scope",
				Detail:      "kernel.yama.ptrace_scope is 0 on host",
				Remediation: "Set kernel.yama.ptrace_scope=1",
				PID:         1001, ProcessName: "node", ServedDir: "/srv/checkout-api",
			},
			{
				CheckID: "iis-server-banner", Severity: "LOW",
				Title:       "Server banner exposed",
				Detail:      "IIS emits X-Powered-By header",
				Remediation: "Remove Server and X-Powered-By headers",
				PID:         1001, ProcessName: "w3wp.exe", ServedDir: "/srv/checkout-api",
			},
		},
	})
	if err != nil {
		t.Fatalf("IngestSnapshot checkout-api: %v", err)
	}

	// App 2 (platform): separate team for RBAC isolation tests.
	_, err = store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-plat", CollectedAt: now,
		App:  model.AppMeta{Name: "infra-router", Environment: "prod", Team: "platform", Criticality: "tier-2"},
		Host: model.HostInfo{Hostname: "plat-01", MachineID: "m-plat-01", OS: "linux", Platform: "kubernetes"},
		Processes: []model.ProcessInfo{
			{PID: 2002, Name: "router", Runtime: "go", RuntimeVersion: "1.23.0", Exposure: "network", ListeningPorts: []uint32{8080}, ServedDir: "/srv/infra-router"},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.6",
			Components: []model.CycloneDXComponent{
				{
					Type: "library", Name: "golang.org/x/net", Version: "0.20.0", PURL: "pkg:golang/golang.org/x/net@0.20.0",
					Properties: []model.CycloneDXProperty{
						{Name: "karon:ecosystem", Value: "golang"},
						{Name: "karon:source_dir", Value: "/srv/infra-router"},
						{Name: "karon:loaded_in_memory", Value: "true"},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("IngestSnapshot infra-router: %v", err)
	}

	vulns := []model.VulnerabilityRecord{
		{
			ID: "CVE-2024-90001", Severity: "HIGH", CVSSScore: 8.2,
			Summary: "Loaded Express vulnerability on 192.168.10.5", Details: "Contact postgres://admin:s3cr3tpass@db.internal:5432/prod",
			Source: "osv.dev", IsKEV: false, EPSSScore: 0.42,
			PURL: "pkg:npm/express@4.18.2", Ecosystem: "npm", PackageName: "express", InstalledVersion: "4.18.2", FixedVersion: "4.19.2",
		},
		{
			ID: "CVE-2024-90002", Severity: "HIGH", CVSSScore: 7.5,
			Summary: "Unloaded Lodash prototype pollution", Source: "osv.dev", IsKEV: false, EPSSScore: 0.05,
			PURL: "pkg:npm/lodash@4.17.15", Ecosystem: "npm", PackageName: "lodash", InstalledVersion: "4.17.15", FixedVersion: "4.17.21",
		},
		{
			ID: "CVE-2024-90003", Severity: "MEDIUM", CVSSScore: 5.3,
			Summary: "Minimist argument parsing flaw", Source: "osv.dev", IsKEV: false, EPSSScore: 0.01,
			PURL: "pkg:npm/minimist@1.2.5", Ecosystem: "npm", PackageName: "minimist", InstalledVersion: "1.2.5", FixedVersion: "1.2.8",
		},
		{
			ID: "CVE-2024-90004", Severity: "MEDIUM", CVSSScore: 6.5,
			Summary: "Platform net KEV", Source: "osv.dev", IsKEV: true, EPSSScore: 0.91,
			PURL: "pkg:golang/golang.org/x/net@0.20.0", Ecosystem: "golang", PackageName: "golang.org/x/net", InstalledVersion: "0.20.0", FixedVersion: "0.23.0",
		},
	}
	for _, v := range vulns {
		if err := store.UpsertVulnerability(ctx, v); err != nil {
			t.Fatalf("UpsertVulnerability %s: %v", v.ID, err)
		}
	}
}

func TestV230_JiraCloudV3SearchAndTaskFallback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, err := OpenStore(filepath.Join(t.TempDir(), "karon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	seedV230AppSecFixture(t, store)

	// 1. Jira Cloud: queries /rest/api/3/search/jql first, NEVER calls /rest/api/2/search,
	//    and retries once with IssueType="Task" when POST /rest/api/2/issue returns 400 invalid issuetype.
	var v3SearchCalls, v2SearchCalls int
	var postedTypes []string
	var putKey string
	cloudClient := &http.Client{
		Transport: v130RoundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/rest/api/3/search/jql":
				v3SearchCalls++
				if v3SearchCalls == 1 {
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"issues":[]}`)), Header: make(http.Header)}, nil
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"issues":[{"key":"OPS-7"}]}`)), Header: make(http.Header)}, nil
			case r.Method == http.MethodGet && r.URL.Path == "/rest/api/2/search":
				v2SearchCalls++
				return &http.Response{StatusCode: 410, Body: io.NopCloser(strings.NewReader(`{"errorMessages":["Gone"]}`)), Header: make(http.Header)}, nil
			case r.Method == http.MethodPost && r.URL.Path == "/rest/api/2/issue":
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				fields, _ := body["fields"].(map[string]any)
				it, _ := fields["issuetype"].(map[string]any)
				name, _ := it["name"].(string)
				postedTypes = append(postedTypes, name)
				if name == "Epic" {
					return &http.Response{
						StatusCode: 400,
						Body:       io.NopCloser(strings.NewReader(`{"errors":{"issuetype":"The issue type selected is invalid."}}`)),
						Header:     make(http.Header),
					}, nil
				}
				return &http.Response{StatusCode: 201, Body: io.NopCloser(strings.NewReader(`{"key":"OPS-7"}`)), Header: make(http.Header)}, nil
			case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/rest/api/2/issue/"):
				putKey = strings.TrimPrefix(r.URL.Path, "/rest/api/2/issue/")
				return &http.Response{StatusCode: 204, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			}
			return &http.Response{StatusCode: 500, Body: io.NopCloser(strings.NewReader("unexpected path: " + r.URL.Path)), Header: make(http.Header)}, nil
		}),
	}

	cloudCfg := JiraConfig{
		BaseURL:    "https://karon-ops.atlassian.net",
		Email:      "bot@karon.sh",
		APIToken:   "tok",
		ProjectKey: "OPS",
		// Empty IssueType triggers default "Epic" + automatic fallback to "Task" on 400 invalid issuetype.
	}
	res1, err := store.PushJiraIssuesWithClient(ctx, cloudCfg, "checkout-api::prod", cloudClient)
	if err != nil || res1.CreatedCount != 1 || res1.Issues[0].RemoteIssueKey != "OPS-7" {
		t.Fatalf("Jira Cloud create with Task fallback failed: res=%+v err=%v", res1, err)
	}
	if v3SearchCalls != 1 || v2SearchCalls != 0 {
		t.Fatalf("expected 1 v3/search/jql call and 0 v2/search calls, got v3=%d v2=%d", v3SearchCalls, v2SearchCalls)
	}
	if len(postedTypes) != 2 || postedTypes[0] != "Epic" || postedTypes[1] != "Task" {
		t.Fatalf("expected POST issuetype fallback [Epic -> Task], got %v", postedTypes)
	}

	// Second push finds OPS-7 via /rest/api/3/search/jql and updates idempotently.
	res2, err := store.PushJiraIssuesWithClient(ctx, cloudCfg, "checkout-api::prod", cloudClient)
	if err != nil || res2.UpdatedCount != 1 || putKey != "OPS-7" {
		t.Fatalf("Jira Cloud dedup update failed: res=%+v putKey=%q err=%v", res2, putKey, err)
	}

	// 2. Legacy Jira Data Center / Server: /rest/api/3/search/jql returns 404 -> falls back to /rest/api/2/search.
	var dcV3Calls, dcV2Calls int
	var dcUpdated string
	dcClient := &http.Client{
		Transport: v130RoundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/rest/api/3/search/jql":
				dcV3Calls++
				return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(`{"message":"not found"}`)), Header: make(http.Header)}, nil
			case r.Method == http.MethodGet && r.URL.Path == "/rest/api/2/search":
				dcV2Calls++
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"issues":[{"key":"DC-99"}]}`)), Header: make(http.Header)}, nil
			case r.Method == http.MethodPut && r.URL.Path == "/rest/api/2/issue/DC-99":
				dcUpdated = "DC-99"
				return &http.Response{StatusCode: 204, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			}
			return &http.Response{StatusCode: 500, Body: io.NopCloser(strings.NewReader("unexpected: " + r.URL.Path)), Header: make(http.Header)}, nil
		}),
	}
	dcRes, err := store.PushJiraIssuesWithClient(ctx, JiraConfig{
		BaseURL: "https://jira.internal.example.com", Email: "bot", APIToken: "pat", ProjectKey: "DC", IssueType: "Epic",
	}, "checkout-api::prod", dcClient)
	if err != nil || dcRes.UpdatedCount != 1 || dcUpdated != "DC-99" || dcV3Calls != 1 || dcV2Calls != 1 {
		t.Fatalf("Jira DC 404 fallback failed: res=%+v dcV3=%d dcV2=%d updated=%q err=%v", dcRes, dcV3Calls, dcV2Calls, dcUpdated, err)
	}
}

func TestV230_SARIFExportLevelsRBACAndRedaction(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(filepath.Join(t.TempDir(), "karon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	seedV230AppSecFixture(t, store)

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{})

	// 1. Fleet-wide GET /api/v1/sarif?download=1
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/sarif?download=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/sarif returned %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/sarif+json") {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, `karon-findings.sarif`) {
		t.Fatalf("unexpected Content-Disposition: %q", cd)
	}

	rawBody := rec.Body.String()
	// Zero secret/IP leakage check across the entire SARIF JSON document!
	for _, canary := range []string{"10.42.88.19", "169.254.170.2", "192.168.10.5", "fd00:ec2::254", "ghp_1234567890", "supersecretjwtvalue", "s3cr3tpass"} {
		if strings.Contains(rawBody, canary) {
			t.Fatalf("SARIF leaked unsanitized canary %q", canary)
		}
	}

	var sarif SARIFLog
	if err := json.Unmarshal(rec.Body.Bytes(), &sarif); err != nil {
		t.Fatalf("decode SARIF: %v", err)
	}
	if sarif.Schema != "https://json.schemastore.org/sarif-2.1.0.json" || sarif.Version != "2.1.0" || len(sarif.Runs) != 1 {
		t.Fatalf("invalid SARIF header: %+v", sarif)
	}
	driver := sarif.Runs[0].Tool.Driver
	if driver.Name != "Karon" || driver.InformationURI != "https://karon.sh" || len(driver.Rules) == 0 {
		t.Fatalf("invalid SARIF tool driver: %+v", driver)
	}

	byRule := map[string]SARIFResult{}
	for _, r := range sarif.Runs[0].Results {
		byRule[r.RuleID] = r
		if r.PartialFingerprints["primaryLocationLineHash"] == "" {
			t.Fatalf("missing deterministic fingerprint on rule %s", r.RuleID)
		}
		if len(r.Locations) == 0 || r.Locations[0].PhysicalLocation.ArtifactLocation.URI == "" {
			t.Fatalf("missing location URI on rule %s", r.RuleID)
		}
	}
	// Verify vulnerability level mapping:
	// - CVE-2024-90001 (HIGH + CONFIRMED LOADED) -> error
	// - CVE-2024-90004 (MEDIUM + CISA KEV) -> error
	// - CVE-2024-90002 (HIGH unloaded non-KEV) -> warning
	// - CVE-2024-90003 (MEDIUM unloaded non-KEV) -> note
	wantLevels := map[string]string{
		"CVE-2024-90001":           "error",
		"CVE-2024-90004":           "error",
		"CVE-2024-90002":           "warning",
		"CVE-2024-90003":           "note",
		"ipv6-imds-egress":         "error",
		"ecs-task-metadata-egress": "error",
		"linux-ptrace-scope":       "warning",
		"iis-server-banner":        "note",
	}
	for ruleID, wantLvl := range wantLevels {
		res, ok := byRule[ruleID]
		if !ok {
			t.Fatalf("missing SARIF result for %s", ruleID)
		}
		if res.Level != wantLvl {
			t.Fatalf("rule %s level = %q, want %q", ruleID, res.Level, wantLvl)
		}
	}
	// Verify required vulnerability properties & help.markdown
	loadedProps := byRule["CVE-2024-90001"].Properties
	if loadedProps["karon_loaded_in_memory"] != true || loadedProps["fixed_version"] != "4.19.2" || loadedProps["team"] != "payments" || loadedProps["purl"] != "pkg:npm/express@4.18.2" {
		t.Fatalf("unexpected CVE-2024-90001 properties: %+v", loadedProps)
	}
	if ruleIdx := byRule["CVE-2024-90001"].RuleIndex; driver.Rules[ruleIdx].Help == nil || !strings.Contains(driver.Rules[ruleIdx].Help.Markdown, "4.19.2") {
		t.Fatalf("expected upgrade advice in rule help.markdown, got %+v", driver.Rules[ruleIdx].Help)
	}

	// 2. RBAC team scoping on GET /api/v1/sarif and GET /api/v1/apps/{id}/sarif
	reqTeam := httptest.NewRequest(http.MethodGet, "/api/v1/sarif", nil)
	reqTeam.Header.Set("X-Karon-Demo-Role", "team:payments")
	recTeam := httptest.NewRecorder()
	srv.ServeHTTP(recTeam, reqTeam)
	if recTeam.Code != http.StatusOK {
		t.Fatalf("team-scoped GET /api/v1/sarif returned %d", recTeam.Code)
	}
	var teamSarif SARIFLog
	_ = json.Unmarshal(recTeam.Body.Bytes(), &teamSarif)
	for _, r := range teamSarif.Runs[0].Results {
		if r.Properties["team"] != "payments" {
			t.Fatalf("team RBAC leak in /api/v1/sarif: %+v", r)
		}
	}

	// Single-app forbidden (403) when outside team scope
	reqForbid := httptest.NewRequest(http.MethodGet, "/api/v1/apps/infra-router::prod/sarif", nil)
	reqForbid.Header.Set("X-Karon-Demo-Role", "team:payments")
	recForbid := httptest.NewRecorder()
	srv.ServeHTTP(recForbid, reqForbid)
	if recForbid.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-team app SARIF, got %d", recForbid.Code)
	}

	// Single-app missing (404)
	recMiss := httptest.NewRecorder()
	srv.ServeHTTP(recMiss, httptest.NewRequest(http.MethodGet, "/api/v1/apps/does-not-exist::prod/sarif", nil))
	if recMiss.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing app SARIF, got %d", recMiss.Code)
	}

	// Single-app allowed (200)
	reqAllow := httptest.NewRequest(http.MethodGet, "/api/v1/apps/checkout-api::prod/sarif", nil)
	reqAllow.Header.Set("X-Karon-Demo-Role", "team:payments")
	recAllow := httptest.NewRecorder()
	srv.ServeHTTP(recAllow, reqAllow)
	if recAllow.Code != http.StatusOK {
		t.Fatalf("expected 200 for allowed app SARIF, got %d", recAllow.Code)
	}
}

func TestV230_DependencyTrackSyncDryRunLiveSSRFAndRBAC(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, err := OpenStore(filepath.Join(t.TempDir(), "karon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	seedV230AppSecFixture(t, store)

	// 1. Dry-run preview via HTTP endpoint + RBAC denial for security_auditor
	srvDry := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{})
	reqDenied := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/dependency-track/sync", strings.NewReader(`{}`))
	reqDenied.Header.Set("X-Karon-Demo-Role", "security_auditor")
	recDenied := httptest.NewRecorder()
	srvDry.ServeHTTP(recDenied, reqDenied)
	if recDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for read-only role on Dependency-Track sync, got %d", recDenied.Code)
	}

	recDry := httptest.NewRecorder()
	srvDry.ServeHTTP(recDry, httptest.NewRequest(http.MethodPost, "/api/v1/integrations/dependency-track/sync", strings.NewReader(`{"app_id":"checkout-api::prod"}`)))
	if recDry.Code != http.StatusOK {
		t.Fatalf("dry-run Dependency-Track sync returned %d: %s", recDry.Code, recDry.Body.String())
	}
	var dryRes DependencyTrackSyncResponse
	_ = json.Unmarshal(recDry.Body.Bytes(), &dryRes)
	if dryRes.LiveConnected || dryRes.BOMCount != 1 || len(dryRes.Payloads) != 1 || dryRes.Payloads[0].BOMBase64 == "" {
		t.Fatalf("unexpected Dependency-Track dry-run response: %+v", dryRes)
	}
	// Verify audit event logged
	audits := srvDry.audit.List("integration.dependency_track.sync", 20, false)
	if len(audits) == 0 {
		t.Fatalf("expected integration.dependency_track.sync audit event, got %+v", srvDry.audit.List("", 20, false))
	}

	// 2. Live mock PUT /api/v1/bom preserving karon:loaded_in_memory=true and karon:serving_now=true
	var gotAPIKey string
	var putBody map[string]any
	dtClient := &http.Client{
		Transport: v130RoundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method != http.MethodPut || r.URL.Path != "/api/v1/bom" {
				t.Fatalf("unexpected Dependency-Track request: %s %s", r.Method, r.URL.Path)
			}
			gotAPIKey = r.Header.Get("X-Api-Key")
			_ = json.NewDecoder(r.Body).Decode(&putBody)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"token":"dt-tok-123"}`)), Header: make(http.Header)}, nil
		}),
	}
	liveRes, err := store.PushDependencyTrackWithClient(ctx, DependencyTrackConfig{
		BaseURL: "https://dtrack.example.com", APIKey: "dt-secret-key", AutoCreate: true,
	}, DependencyTrackSyncRequest{AppID: "checkout-api::prod", SpecVersion: "1.6"}, AccessContext{Role: "admin", CanAdmin: true, CanWriteVEX: true}, dtClient)
	if err != nil || !liveRes.LiveConnected || liveRes.SyncedCount != 1 || liveRes.Payloads[0].UploadToken != "dt-tok-123" {
		t.Fatalf("live Dependency-Track push failed: res=%+v err=%v", liveRes, err)
	}
	if gotAPIKey != "dt-secret-key" || putBody["projectName"] != "checkout-api" || putBody["projectVersion"] != "prod" || putBody["autoCreate"] != true {
		t.Fatalf("unexpected Dependency-Track PUT body/headers: key=%q body=%+v", gotAPIKey, putBody)
	}
	rawBOM, err := base64.StdEncoding.DecodeString(putBody["bom"].(string))
	if err != nil {
		t.Fatalf("decode base64 BOM: %v", err)
	}
	var decodedBOM model.CycloneDXBOM
	if err := json.Unmarshal(rawBOM, &decodedBOM); err != nil {
		t.Fatalf("unmarshal CycloneDX BOM: %v", err)
	}
	sawLoaded, sawServing := false, false
	for _, c := range decodedBOM.Components {
		if c.Name == "express" {
			if c.GetProperty("karon:loaded_in_memory") == "true" {
				sawLoaded = true
			}
			if c.GetProperty("karon:serving_now") == "true" {
				sawServing = true
			}
		}
	}
	if !sawLoaded || !sawServing {
		t.Fatalf("expected karon:loaded_in_memory=true and karon:serving_now=true in uploaded BOM, loaded=%v serving=%v", sawLoaded, sawServing)
	}

	// 3. SSRF private-IP & IMDS rejection
	for _, badURL := range []string{"http://10.0.0.15:8081", "http://127.0.0.1:8081", "http://169.254.169.254/latest", "file:///etc/passwd"} {
		_, err := store.PushDependencyTrackWithClient(ctx, DependencyTrackConfig{
			BaseURL: badURL, APIKey: "dt-key", AutoCreate: true,
		}, DependencyTrackSyncRequest{}, AccessContext{Role: "admin", CanAdmin: true}, dtClient)
		if err == nil {
			t.Fatalf("expected SSRF rejection for Dependency-Track URL %q", badURL)
		}
	}
}

func TestV230_DefectDojoSyncDryRunLiveSSRFAndRBAC(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, err := OpenStore(filepath.Join(t.TempDir(), "karon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	seedV230AppSecFixture(t, store)

	// 1. Dry-run preview & RBAC denial
	srvDry := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{})
	reqDenied := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/defectdojo/sync", strings.NewReader(`{}`))
	reqDenied.Header.Set("X-Karon-Demo-Role", "security_auditor")
	recDenied := httptest.NewRecorder()
	srvDry.ServeHTTP(recDenied, reqDenied)
	if recDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for read-only role on DefectDojo sync, got %d", recDenied.Code)
	}

	recDry := httptest.NewRecorder()
	srvDry.ServeHTTP(recDry, httptest.NewRequest(http.MethodPost, "/api/v1/integrations/defectdojo/sync", strings.NewReader(`{"app_id":"checkout-api::prod"}`)))
	if recDry.Code != http.StatusOK {
		t.Fatalf("dry-run DefectDojo sync returned %d: %s", recDry.Code, recDry.Body.String())
	}
	var dryRes DefectDojoSyncResponse
	_ = json.Unmarshal(recDry.Body.Bytes(), &dryRes)
	if dryRes.LiveConnected || dryRes.ScanType != "SARIF" || dryRes.SARIFResultCount < 5 {
		t.Fatalf("unexpected DefectDojo dry-run response: %+v", dryRes)
	}
	audits := srvDry.audit.List("integration.defectdojo.sync", 20, false)
	if len(audits) == 0 {
		t.Fatalf("expected integration.defectdojo.sync audit event, got %+v", srvDry.audit.List("", 20, false))
	}

	// 2. Live mock multipart POST /api/v2/import-scan/
	var gotAuth string
	formFields := map[string]string{}
	var gotFileName string
	var gotSARIF SARIFLog
	dojoClient := &http.Client{
		Transport: v130RoundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method != http.MethodPost || r.URL.Path != "/api/v2/import-scan/" {
				t.Fatalf("unexpected DefectDojo request: %s %s", r.Method, r.URL.Path)
			}
			gotAuth = r.Header.Get("Authorization")
			_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil {
				t.Fatalf("parse multipart header: %v", err)
			}
			mr := multipart.NewReader(r.Body, params["boundary"])
			for {
				p, err := mr.NextPart()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatalf("read multipart part: %v", err)
				}
				data, _ := io.ReadAll(p)
				if p.FormName() == "file" {
					gotFileName = p.FileName()
					_ = json.Unmarshal(data, &gotSARIF)
				} else {
					formFields[p.FormName()] = string(data)
				}
			}
			return &http.Response{StatusCode: 201, Body: io.NopCloser(strings.NewReader(`{"test":42}`)), Header: make(http.Header)}, nil
		}),
	}
	liveRes, err := store.PushDefectDojoWithClient(ctx, DefectDojoConfig{
		BaseURL: "https://defectdojo.example.com", APIKey: "dd-api-token", EngagementID: 7,
	}, DefectDojoSyncRequest{AppID: "checkout-api::prod", EngagementID: 11}, AccessContext{Role: "admin", CanAdmin: true, CanWriteVEX: true}, dojoClient)
	if err != nil || !liveRes.LiveConnected || !liveRes.Synced || liveRes.TestID != 42 || liveRes.EngagementID != 11 {
		t.Fatalf("live DefectDojo push failed: res=%+v err=%v", liveRes, err)
	}
	if gotAuth != "Token dd-api-token" || formFields["scan_type"] != "SARIF" || formFields["engagement"] != "11" || formFields["active"] != "true" || formFields["verified"] != "true" || gotFileName != "karon.sarif" {
		t.Fatalf("unexpected DefectDojo multipart payload: auth=%q fields=%+v file=%q", gotAuth, formFields, gotFileName)
	}
	if gotSARIF.Version != "2.1.0" || len(gotSARIF.Runs) != 1 || len(gotSARIF.Runs[0].Results) == 0 {
		t.Fatalf("expected valid SARIF 2.1.0 file upload, got %+v", gotSARIF)
	}

	// 3. SSRF private-IP & IMDS rejection
	for _, badURL := range []string{"http://192.168.1.50:8080", "http://localhost:8080", "http://169.254.169.254/latest", "gopher://127.0.0.1:6379"} {
		_, err := store.PushDefectDojoWithClient(ctx, DefectDojoConfig{
			BaseURL: badURL, APIKey: "dd-token", EngagementID: 1,
		}, DefectDojoSyncRequest{}, AccessContext{Role: "admin", CanAdmin: true}, dojoClient)
		if err == nil {
			t.Fatalf("expected SSRF rejection for DefectDojo URL %q", badURL)
		}
	}
}

func TestV230_LiboqsAndPQCFFICBOMScoring(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, err := OpenStore(filepath.Join(t.TempDir(), "karon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now().UTC()
	_, err = store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-pqc-ffi", CollectedAt: now,
		App:  model.AppMeta{Name: "pqc-signer-svc", Environment: "prod", Team: "crypto", Criticality: "tier-1"},
		Host: model.HostInfo{Hostname: "pqc-node-01", MachineID: "m-pqc-01", OS: "linux", Platform: "kubernetes"},
		Processes: []model.ProcessInfo{
			{PID: 501, Name: "pqc-signer", Runtime: "rust", RuntimeVersion: "1.82.0", Exposure: "network", ListeningPorts: []uint32{8443}, ServedDir: "/srv/pqc-signer"},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.6",
			Components: []model.CycloneDXComponent{
				{
					Type: "library", Name: "oqs-rs", Version: "0.10.1", PURL: "pkg:cargo/oqs-rs@0.10.1",
					Properties: []model.CycloneDXProperty{
						{Name: "karon:ecosystem", Value: "cargo"},
						{Name: "karon:loaded_in_memory", Value: "true"},
					},
				},
				{
					Type: "library", Name: "oqs-sys", Version: "0.10.1", PURL: "pkg:cargo/oqs-sys@0.10.1",
					Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "cargo"}},
				},
				{
					Type: "library", Name: "liboqs-python", Version: "0.12.0", PURL: "pkg:pypi/liboqs-python@0.12.0",
					Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "pypi"}},
				},
				{
					Type: "library", Name: "oqs-provider", Version: "0.8.0", PURL: "pkg:generic/oqs-provider@0.8.0",
					Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "native"}},
				},
				{
					Type: "library", Name: "pqcrypto-mlkem", Version: "0.1.0", PURL: "pkg:cargo/pqcrypto-mlkem@0.1.0",
					Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "cargo"}},
				},
				{
					// Custom FFI wrapper recognized purely via CycloneDX karon:pqc_provider / karon:pqc_ffi properties
					Type: "library", Name: "acme-ffi-kem-bridge", Version: "1.0.0", PURL: "pkg:generic/acme-ffi-kem-bridge@1.0.0",
					Properties: []model.CycloneDXProperty{
						{Name: "karon:ecosystem", Value: "native"},
						{Name: "karon:pqc_provider", Value: "liboqs"},
						{Name: "karon:pqc_ffi", Value: "true"},
						{Name: "karon:loaded_in_memory", Value: "true"},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("IngestSnapshot pqc-signer-svc: %v", err)
	}

	rep, err := store.GetCBOMReport(ctx, AccessContext{Role: "admin", CanAdmin: true})
	if err != nil {
		t.Fatalf("GetCBOMReport: %v", err)
	}
	if rep.Summary.TotalCryptoAssets != 6 || rep.Summary.QuantumSafeCount != 6 || rep.Summary.CryptoLibrariesCount != 6 || rep.Summary.QuantumReadinessScore != 100 {
		t.Fatalf("expected all 6 PQC FFI / liboqs libraries scored quantum_safe (100%% readiness), got %+v", rep.Summary)
	}
	seenNames := map[string]CBOMCryptoLibrary{}
	for _, lib := range rep.CryptoLibraries {
		seenNames[lib.Name] = lib
		if lib.QuantumStatus != "quantum_safe" {
			t.Fatalf("expected %s to be quantum_safe, got %q", lib.Name, lib.QuantumStatus)
		}
		if len(lib.PQCAlgorithms) < 2 {
			t.Fatalf("expected ML-KEM/ML-DSA algorithms on %s, got %+v", lib.Name, lib.PQCAlgorithms)
		}
	}
	for _, expected := range []string{"oqs-rs", "oqs-sys", "liboqs-python", "oqs-provider", "pqcrypto-mlkem", "acme-ffi-kem-bridge"} {
		if _, ok := seenNames[expected]; !ok {
			t.Fatalf("expected %s in CBOMReport.CryptoLibraries, got %+v", expected, rep.CryptoLibraries)
		}
	}
	if !seenNames["acme-ffi-kem-bridge"].PQCFFI || seenNames["acme-ffi-kem-bridge"].PQCProvider != "liboqs" {
		t.Fatalf("expected karon:pqc_ffi/karon:pqc_provider metadata on custom bridge, got %+v", seenNames["acme-ffi-kem-bridge"])
	}
	foundPQCAlgo := false
	for _, ab := range rep.Algorithms {
		if strings.Contains(ab.Algorithm, "ML-KEM") && strings.Contains(ab.Algorithm, "ML-DSA") && ab.QuantumStatus == "quantum_safe" && ab.Count == 6 {
			foundPQCAlgo = true
		}
	}
	if !foundPQCAlgo {
		t.Fatalf("expected ML-KEM / ML-DSA quantum_safe algorithm breakdown (count=6), got %+v", rep.Algorithms)
	}

	// Verify CycloneDX 1.6 CBOM export includes PQC properties
	bom, err := store.ExportCBOM(ctx, AccessContext{Role: "admin", CanAdmin: true})
	if err != nil {
		t.Fatalf("ExportCBOM: %v", err)
	}
	rawExport, _ := json.Marshal(bom)
	if !bytes.Contains(rawExport, []byte(`"karon:pqc_algorithms"`)) || !bytes.Contains(rawExport, []byte(`"ML-KEM,ML-DSA"`)) {
		t.Fatalf("expected karon:pqc_algorithms in CBOM export, got %s", string(rawExport))
	}
}

func TestV230_CycloneDXLicenseChoicesAndDependencyTrackClassifierNormalization(t *testing.T) {
	t.Parallel()

	// 1. SPDX license choice mapping (strict CycloneDX 1.5/1.6 validator parity)
	single := model.MakeLicenseChoices("Apache-2.0")
	if len(single) != 1 || single[0].License == nil || single[0].License.ID != "Apache-2.0" || single[0].Expression != "" {
		t.Fatalf("expected single SPDX ID, got %+v", single)
	}
	expr := model.MakeLicenseChoices("Apache-2.0 OR BSD-3-Clause")
	if len(expr) != 1 || expr[0].Expression != "Apache-2.0 OR BSD-3-Clause" || expr[0].License != nil {
		t.Fatalf("expected CycloneDX expression for compound SPDX string, got %+v", expr)
	}
	nonSPDX := model.MakeLicenseChoices("BSL-1.1")
	if len(nonSPDX) != 1 || nonSPDX[0].License == nil || nonSPDX[0].License.Name != "BSL-1.1" || nonSPDX[0].License.ID != "" {
		t.Fatalf("expected license.name fallback for non-SPDX ID, got %+v", nonSPDX)
	}
	if (model.CycloneDXComponent{Licenses: expr}).PrimaryLicense() != "Apache-2.0 OR BSD-3-Clause" {
		t.Fatalf("PrimaryLicense failed to read Expression")
	}
	if (model.CycloneDXComponent{Licenses: nonSPDX}).PrimaryLicense() != "BSL-1.1" {
		t.Fatalf("PrimaryLicense failed to read License.Name")
	}

	// 2. Dependency-Track 4.x Classifier normalization for cryptographic-asset components
	bom := &model.CycloneDXBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Components: []model.CycloneDXComponent{
			{
				Type:             "cryptographic-asset",
				Name:             "TLS 1.1",
				Version:          "1.1",
				CryptoProperties: &model.CycloneDXCryptoProperties{AssetType: "protocol"},
				Properties:       []model.CycloneDXProperty{{Name: "karon:quantum_status", Value: "weak_classic"}},
			},
			{
				Type:       "library",
				Name:       "log4j-core",
				Version:    "2.14.1",
				Properties: []model.CycloneDXProperty{{Name: "karon:loaded_in_memory", Value: "true"}},
			},
		},
	}
	loaded := ensureDependencyTrackRuntimeProps(bom)
	if loaded != 1 {
		t.Fatalf("expected 1 loaded component, got %d", loaded)
	}
	if bom.Components[0].Type != "library" || bom.Components[0].CryptoProperties != nil {
		t.Fatalf("expected cryptographic-asset normalized to library with nil CryptoProperties, got %+v", bom.Components[0])
	}
	if bom.Components[0].GetProperty("karon:original_cdx_type") != "cryptographic-asset" {
		t.Fatalf("expected karon:original_cdx_type=cryptographic-asset preserved, got %+v", bom.Components[0].Properties)
	}
	if bom.Components[0].GetProperty("karon:serving_now") != "true" || bom.Components[1].GetProperty("karon:serving_now") != "true" {
		t.Fatalf("expected karon:serving_now=true stamped on all components")
	}
}
