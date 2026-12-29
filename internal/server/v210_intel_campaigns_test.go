package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

// TestV210_SignedIntelBundleAndOfflineMode verifies:
// 1. Ed25519 keygen, signed bundle export, and verified import hydrate OSV advisories, KEV, EPSS, and EOL catalogs.
// 2. Tampered payloads and unsigned/badly-signed bundles fail closed when verifyPubKeyPath is configured.
// 3. --offline mode blocks 100% of outbound HTTP requests while matching imported offline intel cleanly.
// 4. Admin-only RBAC enforcement on /api/v1/admin/intel-bundle/*.
func TestV210_SignedIntelBundleAndOfflineMode(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	keyDir := t.TempDir()

	privPath, pubPath, keyID, err := GenerateIntelKeypair(keyDir)
	if err != nil {
		t.Fatalf("GenerateIntelKeypair: %v", err)
	}
	if keyID == "" {
		t.Fatal("expected non-empty Ed25519 keyID")
	}

	// Build an "online" source store with a custom CVE + KEV + EPSS + EOL lifecycle
	srcStore, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer srcStore.Close()

	customCVE := "CVE-2026-99999"
	customPURL := "pkg:npm/airgap-widget@1.2.3"
	srcStore.KEV().ImportKEVList([]string{customCVE})
	srcStore.EPSS().ImportBaselines(map[string]EPSSScore{customCVE: {Score: 0.88, Percentile: 0.99}})
	if err := srcStore.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID: customCVE, Severity: "CRITICAL", CVSSScore: 9.8, Summary: "Air-gap test RCE",
		FixedVersion: "1.2.4", Ecosystem: "npm", PackageName: "airgap-widget", InstalledVersion: "1.2.3",
		PURL: customPURL, Source: "osv.dev", IsKEV: true, EPSSScore: 0.88, EPSSPercentile: 0.99,
	}); err != nil {
		t.Fatal(err)
	}
	ImportEOLCatalog([]EOLProductExport{{
		Product: "custom-airgap-rt",
		Latest:  "3.0",
		Cycles:  []EOLCycleExport{{Cycle: "1.0", EOLDate: "2023-01-01"}, {Cycle: "3.0", EOLDate: "2029-12-31"}},
	}})

	bundleBytes, manifest, err := ExportIntelBundle(ctx, srcStore, privPath)
	if err != nil {
		t.Fatalf("ExportIntelBundle: %v", err)
	}
	if manifest.SignatureEd25519 == "" || manifest.KeyID != keyID || manifest.Counts.OSVAdvisories < 1 {
		t.Fatalf("unexpected bundle manifest: %+v", manifest)
	}

	// Air-gapped target store
	airgapStore, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer airgapStore.Close()

	// 1. Tampered payload MUST fail closed (SHA-256 mismatch)
	gzReader, _ := gzip.NewReader(bytes.NewReader(bundleBytes))
	plainJSON, _ := io.ReadAll(gzReader)
	_ = gzReader.Close()
	tampered := bytes.Replace(plainJSON, []byte("Air-gap test RCE"), []byte("Tampered RCE!!!!"), 1)
	if _, err := ImportIntelBundle(ctx, airgapStore, tampered, pubPath, "admin"); err == nil {
		t.Fatal("expected tampered intel bundle to fail SHA-256 check")
	}

	// 2. Wrong public key MUST fail closed (signature verification failure)
	_, wrongPub, _, err := GenerateIntelKeypair(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ImportIntelBundle(ctx, airgapStore, bundleBytes, wrongPub, "admin"); err == nil {
		t.Fatal("expected bundle signed by different key to fail closed")
	}

	// 3. Unsigned bundle MUST fail closed when verifyPubKeyPath is configured
	unsignedBytes, _, err := ExportIntelBundle(ctx, srcStore, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ImportIntelBundle(ctx, airgapStore, unsignedBytes, pubPath, "admin"); err == nil {
		t.Fatal("expected unsigned bundle to fail closed when verifyPubKeyPath is set")
	}

	// 4. Admin HTTP API import with valid signed bundle succeeds; non-admin gets 403
	enricher := NewCVEEnricher(airgapStore)
	var outboundHits atomic.Int32
	enricher.SetHTTPClient(&http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			outboundHits.Add(1)
			return nil, context.DeadlineExceeded
		}),
	})
	srv := NewServerWithOptions(airgapStore, enricher, ServerOptions{
		OfflineMode:       true,
		IntelSigningKey:   privPath,
		IntelVerifyPubKey: pubPath,
		ReadAuthenticator: func(r *http.Request) (string, *SessionUser, *AccessContext, bool, string) {
			role := r.Header.Get("X-Test-Role")
			acc := &AccessContext{Role: role, CanAdmin: role == "admin", RBACEnabled: true}
			return DefaultTenantID, &SessionUser{Email: role + "@acme.io"}, acc, true, ""
		},
	})

	// Non-admin rejected with 403
	reqDenied := httptest.NewRequest(http.MethodGet, "/api/v1/admin/intel-bundle/status", nil)
	reqDenied.Header.Set("X-Test-Role", "security_auditor")
	recDenied := httptest.NewRecorder()
	srv.ServeHTTP(recDenied, reqDenied)
	if recDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin intel-bundle status, got %d", recDenied.Code)
	}

	// Admin imports signed gzipped bundle via POST /api/v1/admin/intel-bundle/import
	reqImp := httptest.NewRequest(http.MethodPost, "/api/v1/admin/intel-bundle/import", bytes.NewReader(bundleBytes))
	reqImp.Header.Set("X-Test-Role", "admin")
	recImp := httptest.NewRecorder()
	srv.ServeHTTP(recImp, reqImp)
	if recImp.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/admin/intel-bundle/import returned %d: %s", recImp.Code, recImp.Body.String())
	}
	var impRec IntelBundleImportRecord
	if err := json.Unmarshal(recImp.Body.Bytes(), &impRec); err != nil {
		t.Fatal(err)
	}
	if !impRec.SignatureVerified || impRec.Counts.OSVAdvisories < 1 || impRec.Counts.KEVEntries < 1 {
		t.Fatalf("unexpected import record: %+v", impRec)
	}

	// Ingest a workload using airgap-widget@1.2.3 and run SyncAll in --offline mode -> zero outbound HTTP calls!
	_, err = airgapStore.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-offline", CollectedAt: time.Now().UTC(),
		App:  model.AppMeta{Name: "airgap-app", Environment: "prod", Team: "core"},
		Host: model.HostInfo{Hostname: "airgap-01", MachineID: "m-ag-01", OS: "linux"},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.6",
			Components: []model.CycloneDXComponent{
				{Type: "library", Name: "airgap-widget", Version: "1.2.3", PURL: customPURL},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	matched, err := enricher.SyncAll(ctx)
	if err != nil {
		t.Fatalf("offline SyncAll returned error: %v", err)
	}
	if outboundHits.Load() != 0 {
		t.Fatalf("expected ZERO outbound HTTP calls in --offline mode, got %d", outboundHits.Load())
	}
	if matched < 1 {
		t.Fatalf("expected offline SyncAll to match >=1 cached advisory, got %d", matched)
	}

	// Verify /api/v1/sync/status & /api/v1/admin/intel-bundle/status report offline_mode=true
	reqSyncSt := httptest.NewRequest(http.MethodGet, "/api/v1/sync/status", nil)
	reqSyncSt.Header.Set("X-Test-Role", "admin")
	recSyncSt := httptest.NewRecorder()
	srv.ServeHTTP(recSyncSt, reqSyncSt)
	var syncSt SyncStatus
	_ = json.Unmarshal(recSyncSt.Body.Bytes(), &syncSt)
	if !syncSt.OfflineMode || syncSt.OSVEnabled {
		t.Fatalf("expected offline_mode=true and osv_enabled=false, got %+v", syncSt)
	}

	reqSt := httptest.NewRequest(http.MethodGet, "/api/v1/admin/intel-bundle/status", nil)
	reqSt.Header.Set("X-Test-Role", "admin")
	recSt := httptest.NewRecorder()
	srv.ServeHTTP(recSt, reqSt)
	var stResp IntelBundleStatusResponse
	_ = json.Unmarshal(recSt.Body.Bytes(), &stResp)
	if !stResp.OfflineMode || !stResp.VerifyKeyConfigured || !stResp.SigningKeyConfigured || stResp.LatestImport == nil || !stResp.LatestImport.SignatureVerified {
		t.Fatalf("unexpected intel-bundle status: %+v", stResp)
	}

	// Verify admin export endpoint downloads valid gzipped bundle
	reqExp := httptest.NewRequest(http.MethodGet, "/api/v1/admin/intel-bundle/export", nil)
	reqExp.Header.Set("X-Test-Role", "admin")
	recExp := httptest.NewRecorder()
	srv.ServeHTTP(recExp, reqExp)
	if recExp.Code != http.StatusOK || !strings.Contains(recExp.Header().Get("Content-Disposition"), "karon-intel-bundle.json.gz") {
		t.Fatalf("unexpected export response: code=%d cd=%q", recExp.Code, recExp.Header().Get("Content-Disposition"))
	}
}

// TestV210_RemediationCampaignsClosedLoopAndGitPR verifies:
// 1. Campaign creation auto-populates affected targets from live inventory.
// 2. Hybrid GitHub PR creation (dry-run preview + mocked live API) and PR merge check -> stale_deploy transition.
// 3. Automatic verified_eliminated transition + campaign completion when a patched snapshot is ingested.
// 4. RBAC (security_auditor read-only, team_member scoped) + multi-tenant isolation.
func TestV210_RemediationCampaignsClosedLoopAndGitPR(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Mock GitHub REST API via in-memory RoundTripper (zero sockets, 100% offline-testable)
	var ghMerged atomic.Bool
	ghClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/payments/issues":
				return &http.Response{
					StatusCode: http.StatusCreated,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"html_url":"https://github.com/acme/payments/pull/77","number":77}`)),
				}, nil
			case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/payments/pulls/77":
				body := `{"state":"open","merged":false}`
				if ghMerged.Load() {
					body = `{"state":"closed","merged":true,"merged_at":"2026-12-29T10:00:00Z"}`
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(body)),
				}, nil
			default:
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(strings.NewReader(`{"message":"not found"}`)),
				}, nil
			}
		}),
	}

	ctx := context.Background()
	now := time.Now().UTC()

	ingestPay := func(log4jVer string) {
		t.Helper()
		_, err := store.IngestSnapshot(ctx, &model.Snapshot{
			SchemaVersion: "1.0", AgentID: "ag-pay", CollectedAt: now,
			App:  model.AppMeta{Name: "payments-api", Environment: "prod", Team: "payments", Owner: "alice@acme.io", Criticality: "tier-1"},
			Host: model.HostInfo{Hostname: "pay-01", MachineID: "m-pay-01", OS: "linux", Platform: "kubernetes"},
			Processes: []model.ProcessInfo{
				{PID: 10, Name: "java", Runtime: "java", RuntimeVersion: "17.0.9", ServedDir: "/app", GitRepo: "https://github.com/acme/payments"},
			},
			SBOM: model.CycloneDXBOM{
				BOMFormat: "CycloneDX", SpecVersion: "1.6",
				Components: []model.CycloneDXComponent{
					{Type: "library", Name: "log4j-core", Version: log4jVer, PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@" + log4jVer, Properties: []model.CycloneDXProperty{{Name: "karon:source_dir", Value: "/app"}}},
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	ingestPay("2.14.1")
	if err := store.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID: "CVE-2021-44228", Severity: "CRITICAL", CVSSScore: 10.0, Summary: "Log4Shell",
		FixedVersion: "2.17.1", Ecosystem: "Maven", PackageName: "log4j-core", InstalledVersion: "2.14.1",
		PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", Source: "osv.dev", IsKEV: true,
	}); err != nil {
		t.Fatal(err)
	}

	// Second team app in same tenant + another tenant's app to prove strict isolation
	_, _ = store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-other", CollectedAt: now,
		App:  model.AppMeta{Name: "billing-legacy", Environment: "prod", Team: "billing", Owner: "bob@acme.io"},
		Host: model.HostInfo{Hostname: "bill-01", MachineID: "m-bill-01", OS: "linux"},
		SBOM: model.CycloneDXBOM{BOMFormat: "CycloneDX", SpecVersion: "1.6", Components: []model.CycloneDXComponent{
			{Type: "library", Name: "log4j-core", Version: "2.14.1", PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
		}},
	})
	_, _ = store.IngestSnapshot(WithTenant(ctx, "tenant-b"), &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-tb", CollectedAt: now,
		App:  model.AppMeta{Name: "other-tenant-app", Environment: "prod", Team: "payments"},
		Host: model.HostInfo{Hostname: "tb-01", MachineID: "m-tb-01", OS: "linux"},
		SBOM: model.CycloneDXBOM{BOMFormat: "CycloneDX", SpecVersion: "1.6", Components: []model.CycloneDXComponent{
			{Type: "library", Name: "log4j-core", Version: "2.14.1", PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
		}},
	})

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		Git: GitConfig{
			GitHubToken:  "ghp_test_token",
			GitHubAPIURL: "https://api.github.test",
			HTTPClient:   ghClient,
		},
		ReadAuthenticator: func(r *http.Request) (string, *SessionUser, *AccessContext, bool, string) {
			tid := firstNonEmpty(r.Header.Get("X-Tenant"), DefaultTenantID)
			role := firstNonEmpty(r.Header.Get("X-Role"), "admin")
			team := r.Header.Get("X-Team")
			acc := &AccessContext{
				Role:        role,
				CanAdmin:    role == "admin",
				CanWriteVEX: role == "admin" || role == "team_member",
				RBACEnabled: true,
			}
			if team != "" {
				acc.AllowedTeams = []string{team}
			}
			return tid, &SessionUser{Email: role + "@acme.io"}, acc, true, ""
		},
	})

	doReq := func(method, path, body, role, team, tenant string) *httptest.ResponseRecorder {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("X-Role", role)
		req.Header.Set("X-Team", team)
		req.Header.Set("X-Tenant", tenant)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// 1. security_auditor is read-only -> 403 on POST /api/v1/campaigns
	if rec := doReq(http.MethodPost, "/api/v1/campaigns", `{"title":"T","target_type":"cve","target_query":"CVE-2021-44228"}`, "security_auditor", "", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for security_auditor campaign create, got %d", rec.Code)
	}

	// 2. team_member (payments) creates campaign -> auto-populates ONLY payments-api (not billing-legacy, not tenant-b)
	recCreate := doReq(http.MethodPost, "/api/v1/campaigns",
		`{"title":"Eliminate Log4Shell","target_type":"cve","target_query":"CVE-2021-44228","fixed_version":"2.17.1"}`,
		"team_member", "payments", DefaultTenantID)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/campaigns returned %d: %s", recCreate.Code, recCreate.Body.String())
	}
	var camp RemediationCampaign
	if err := json.Unmarshal(recCreate.Body.Bytes(), &camp); err != nil {
		t.Fatal(err)
	}
	if camp.TotalTargets != 1 || camp.Targets[0].AppID != "payments-api::prod" || camp.Targets[0].GitRepo != "https://github.com/acme/payments" {
		t.Fatalf("unexpected auto-populated campaign targets: %+v", camp)
	}
	targetID := camp.Targets[0].ID

	// Tenant isolation: tenant-b cannot see default tenant's campaign
	recOtherTenant := doReq(http.MethodGet, "/api/v1/campaigns", "", "admin", "", "tenant-b")
	if strings.Contains(recOtherTenant.Body.String(), camp.ID) {
		t.Fatalf("tenant-b saw default tenant campaign: %s", recOtherTenant.Body.String())
	}

	// Team isolation: billing team cannot see payments campaign
	recOtherTeam := doReq(http.MethodGet, "/api/v1/campaigns", "", "team_member", "billing", DefaultTenantID)
	if strings.Contains(recOtherTeam.Body.String(), camp.ID) {
		t.Fatalf("billing team saw payments-only campaign: %s", recOtherTeam.Body.String())
	}

	// 3. Dry-run PR preview
	recPrev := doReq(http.MethodPost, "/api/v1/campaigns/"+camp.ID+"/targets/"+itoaSmall(int(targetID))+"/pr?dry_run=1", "", "team_member", "payments", DefaultTenantID)
	if recPrev.Code != http.StatusOK || !strings.Contains(recPrev.Body.String(), `"mode":"preview"`) {
		t.Fatalf("unexpected dry-run PR preview: code=%d body=%s", recPrev.Code, recPrev.Body.String())
	}

	// 4. Live mocked GitHub PR/Issue open -> persists PR URL & transitions state to pr_opened
	recPR := doReq(http.MethodPost, "/api/v1/campaigns/"+camp.ID+"/targets/"+itoaSmall(int(targetID))+"/pr", "", "team_member", "payments", DefaultTenantID)
	if recPR.Code != http.StatusOK || !strings.Contains(recPR.Body.String(), `"mode":"live"`) || !strings.Contains(recPR.Body.String(), `pull/77`) {
		t.Fatalf("unexpected live PR open response: code=%d body=%s", recPR.Code, recPR.Body.String())
	}

	// 5. Simulate PR merged in GitHub while old log4j 2.14.1 is STILL running in prod -> verify MUST flag stale_deploy!
	ghMerged.Store(true)
	recVer := doReq(http.MethodPost, "/api/v1/campaigns/"+camp.ID+"/verify", "", "team_member", "payments", DefaultTenantID)
	if recVer.Code != http.StatusOK {
		t.Fatalf("POST verify returned %d: %s", recVer.Code, recVer.Body.String())
	}
	var verRes VerifyCampaignResult
	_ = json.Unmarshal(recVer.Body.Bytes(), &verRes)
	if verRes.GitPRsChecked != 1 || verRes.StaleDeployFlaggedNow != 1 || verRes.Campaign.Targets[0].State != "stale_deploy" {
		t.Fatalf("expected stale_deploy detection after GitHub PR merge, got %+v", verRes)
	}

	// Overview reflects active_campaigns=1 and stale_deploy_targets=1
	ov, _ := store.GetOverview(ctx)
	if ov.ActiveCampaigns != 1 || ov.StaleDeployTargets != 1 {
		t.Fatalf("expected overview active_campaigns=1 stale_deploy_targets=1, got %d / %d", ov.ActiveCampaigns, ov.StaleDeployTargets)
	}

	// 6. Now ingest a PATCHED snapshot (log4j-core@2.17.1) -> automatic live verification MUST mark verified_eliminated + completed!
	ingestPay("2.17.1")
	recAfter := doReq(http.MethodGet, "/api/v1/campaigns/"+camp.ID, "", "team_member", "payments", DefaultTenantID)
	var campDone RemediationCampaign
	_ = json.Unmarshal(recAfter.Body.Bytes(), &campDone)
	if campDone.Status != "completed" || campDone.ProgressPercent != 100 || campDone.Targets[0].State != "verified_eliminated" || campDone.Targets[0].VerifiedAt == "" {
		t.Fatalf("expected automatic closed-loop completion after patched ingest, got %+v", campDone)
	}
}

// TestV210_SeedDemoDataAndNewMCPTools verifies the refreshed v2.1.0 demo landscape
// and the 3 new read-only RBAC-scoped MCP tools (10 tools total).
func TestV210_SeedDemoDataAndNewMCPTools(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ctx := context.Background()
	if err := SeedDemoData(ctx, store); err != nil {
		t.Fatalf("SeedDemoData: %v", err)
	}

	// 1. CONFIRMED LOADED on Log4Shell
	vulns, err := store.ListVulnerabilities(ctx, "LOADED", "CVE-2021-44228", "")
	if err != nil || len(vulns) == 0 || !vulns[0].ConfirmedLoaded {
		t.Fatalf("expected CVE-2021-44228 ConfirmedLoaded in demo seed, got %+v (err=%v)", vulns, err)
	}

	// 2. SBOM Drift Diff on order-fulfilment-api::prod works out of the box
	diff, err := store.GetAppSBOMDiff(ctx, "order-fulfilment-api::prod")
	if err != nil || !diff.HasPrevious || (len(diff.Added)+len(diff.Upgraded)+len(diff.Removed)) == 0 {
		t.Fatalf("expected non-empty SBOM diff on order-fulfilment-api::prod, got %+v (err=%v)", diff, err)
	}

	// 3. CBOM populated (weak_classic + quantum_vulnerable + quantum_safe)
	cbom, err := store.GetCBOMReport(ctx, AccessContext{})
	if err != nil || cbom.Summary.WeakClassicCount == 0 || cbom.Summary.QuantumVulnerableCount == 0 || cbom.Summary.QuantumSafeCount == 0 {
		t.Fatalf("expected rich CBOM mix in demo seed, got %+v (err=%v)", cbom.Summary, err)
	}

	// 4. AI Radar populated (Ollama, ML-BOM, OpenAI DB-to-AI path, exposed MCP server)
	ai, err := store.GetAIRadar(ctx, AccessContext{})
	if err != nil || ai.Summary.LocalInferenceServers == 0 || ai.Summary.MLBOMModels < 2 ||
		ai.Summary.SaaSLLMSDKApps == 0 || ai.Summary.LiveMCPServers == 0 || ai.Summary.AIDataFlowRisks == 0 {
		t.Fatalf("expected rich AI Radar in demo seed, got %+v (err=%v)", ai.Summary, err)
	}

	// 5. 2 seeded Remediation Campaigns including a stale_deploy target
	camps, err := store.ListCampaigns(ctx, AccessContext{})
	if err != nil || len(camps) < 2 {
		t.Fatalf("expected >= 2 seeded campaigns, got %d (err=%v)", len(camps), err)
	}
	foundStale := false
	for _, c := range camps {
		if c.StaleDeployCount > 0 {
			foundStale = true
		}
	}
	if !foundStale {
		t.Fatalf("expected at least one stale_deploy target in seeded campaigns: %+v", camps)
	}

	// 6. Verify 10 MCP tools in tools/list and execute all 3 new tools with RBAC scoping
	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{})
	callMCP := func(payload string, demoRoleHeader string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(payload))
		if demoRoleHeader != "" {
			req.Header.Set("X-Karon-Demo-Role", demoRoleHeader)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	recList := callMCP(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, "")
	if recList.Code != http.StatusOK {
		t.Fatalf("MCP tools/list failed: %d", recList.Code)
	}
	var listOut struct {
		Result struct {
			Tools []mcpToolDef `json:"tools"`
		} `json:"result"`
	}
	_ = json.Unmarshal(recList.Body.Bytes(), &listOut)
	if len(listOut.Result.Tools) != 14 {
		t.Fatalf("expected 14 MCP tools, got %d", len(listOut.Result.Tools))
	}

	for _, toolName := range []string{"karon_get_cbom_summary", "karon_get_ai_radar", "karon_list_campaigns"} {
		rec := callMCP(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"`+toolName+`","arguments":{}}}`, "")
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"isError":true`) {
			t.Fatalf("MCP tool %s failed: code=%d body=%s", toolName, rec.Code, rec.Body.String())
		}
	}

	// Verify RBAC scoping on new MCP tools (fulfilment-eng should NOT see supply-chain warehouse-erp-legacy)
	recScoped := callMCP(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"karon_list_campaigns","arguments":{}}}`, "team:fulfilment-eng")
	if strings.Contains(recScoped.Body.String(), "warehouse-erp-legacy") {
		t.Fatalf("MCP karon_list_campaigns leaked supply-chain target to fulfilment-eng: %s", recScoped.Body.String())
	}
}
