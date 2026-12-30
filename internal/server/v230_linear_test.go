package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func seedV230LinearFixture(t *testing.T, store *Store) {
	t.Helper()
	seedV230AppSecFixture(t, store)

	ctx := context.Background()
	now := time.Now().UTC()

	// Add a CRITICAL CVE app on team "payments" to verify Priority=1 (Urgent) vs Priority=2 (High).
	_, err := store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-pay-crit", CollectedAt: now,
		App:  model.AppMeta{Name: "billing-ledger", Environment: "prod", Team: "payments", Criticality: "tier-1"},
		Host: model.HostInfo{Hostname: "pay-02", MachineID: "m-pay-02", OS: "linux", Platform: "aws"},
		Processes: []model.ProcessInfo{
			{PID: 3003, Name: "java", Runtime: "java", RuntimeVersion: "17.0.9", Exposure: "internet", ListeningPorts: []uint32{8443}, ServedDir: "/srv/billing-ledger"},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.6",
			Components: []model.CycloneDXComponent{
				{
					Type: "library", Name: "log4j-core", Version: "2.14.1", PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
					Properties: []model.CycloneDXProperty{
						{Name: "karon:ecosystem", Value: "maven"},
						{Name: "karon:source_dir", Value: "/srv/billing-ledger"},
						{Name: "karon:loaded_in_memory", Value: "true"},
					},
				},
			},
		},
		SecurityFindings: []model.SecurityFinding{
			{
				CheckID: "exposed-secret-env", Severity: "CRITICAL",
				Title:       "Database secret in runtime config",
				Detail:      "Observed postgres://billing:topsecretpw99@10.20.30.40:5432/ledger with ghp_9876543210abcdefghij987654",
				Remediation: "Move credentials into managed secrets store",
				PID:         3003, ProcessName: "java", ServedDir: "/srv/billing-ledger",
			},
		},
	})
	if err != nil {
		t.Fatalf("IngestSnapshot billing-ledger: %v", err)
	}
	if err := store.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID: "CVE-2021-44228", Severity: "CRITICAL", CVSSScore: 10.0,
		Summary: "Log4Shell RCE", Source: "osv.dev", IsKEV: true, EPSSScore: 0.97,
		PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", Ecosystem: "maven",
		PackageName: "log4j-core", InstalledVersion: "2.14.1", FixedVersion: "2.17.1",
	}); err != nil {
		t.Fatalf("UpsertVulnerability CVE-2021-44228: %v", err)
	}

	// Give infra-router (team: platform) a HIGH CVE so cross-team RBAC filtering is directly verifiable.
	if err := store.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID: "CVE-2024-90005", Severity: "HIGH", CVSSScore: 8.1,
		Summary: "Router HTTP/2 DoS", Source: "osv.dev", IsKEV: false, EPSSScore: 0.35,
		PURL: "pkg:golang/golang.org/x/net@0.20.0", Ecosystem: "golang",
		PackageName: "golang.org/x/net", InstalledVersion: "0.20.0", FixedVersion: "0.23.0",
	}); err != nil {
		t.Fatalf("UpsertVulnerability CVE-2024-90005: %v", err)
	}
}

type mockLinearGraphQLServer struct {
	mu             sync.Mutex
	expectedAPIKey string
	authHeaders    []string
	teamsCalls     int
	issuesCalls    int
	createCalls    int
	updateCalls    int
	nextNum        int
	teams          []map[string]string
	issues         map[string]linearRemoteIssue
	forceGQLError  string
	forceHTTPCode  int
}

func newMockLinearGraphQLServer(t *testing.T, expectedAPIKey string) (*httptest.Server, *mockLinearGraphQLServer) {
	t.Helper()
	m := &mockLinearGraphQLServer{
		expectedAPIKey: expectedAPIKey,
		teams: []map[string]string{
			{"id": "team-uuid-eng", "key": "ENG", "name": "Engineering"},
			{"id": "team-uuid-kar", "key": "KAR", "name": "Karon Security"},
		},
		issues: map[string]linearRemoteIssue{},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()

		auth := r.Header.Get("Authorization")
		m.authHeaders = append(m.authHeaders, auth)
		if m.forceHTTPCode > 0 {
			w.WriteHeader(m.forceHTTPCode)
			_, _ = w.Write([]byte(`{"error":"upstream failure"}`))
			return
		}
		if auth != m.expectedAPIKey {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errors":[{"message":"Authentication required"}]}`))
			return
		}
		if m.forceGQLError != "" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"errors": []map[string]string{{"message": m.forceGQLError}},
			})
			return
		}

		var req linearGraphQLRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")

		switch {
		case strings.Contains(req.Query, "teams {"):
			m.teamsCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"teams": map[string]any{"nodes": m.teams}},
			})
		case strings.Contains(req.Query, "team(id: $teamId)"):
			m.issuesCalls++
			nodes := make([]linearRemoteIssue, 0, len(m.issues))
			for _, iss := range m.issues {
				nodes = append(nodes, iss)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"team": map[string]any{
						"issues": map[string]any{"nodes": nodes},
					},
				},
			})
		case strings.Contains(req.Query, "issueCreate"):
			m.createCalls++
			m.nextNum++
			input, _ := req.Variables["input"].(map[string]any)
			id := fmt.Sprintf("issue-uuid-%d", m.nextNum)
			ident := fmt.Sprintf("KAR-%d", m.nextNum)
			created := linearRemoteIssue{
				ID:          id,
				Identifier:  ident,
				URL:         "https://linear.app/karon/issue/" + ident,
				Title:       fmt.Sprintf("%v", input["title"]),
				Description: fmt.Sprintf("%v", input["description"]),
			}
			m.issues[id] = created
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"issueCreate": map[string]any{
						"success": true,
						"issue":   created,
					},
				},
			})
		case strings.Contains(req.Query, "issueUpdate"):
			m.updateCalls++
			id, _ := req.Variables["id"].(string)
			input, _ := req.Variables["input"].(map[string]any)
			existing, ok := m.issues[id]
			if !ok {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"errors": []map[string]string{{"message": "Entity not found"}},
				})
				return
			}
			existing.Title = fmt.Sprintf("%v", input["title"])
			existing.Description = fmt.Sprintf("%v", input["description"])
			m.issues[id] = existing
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"issueUpdate": map[string]any{
						"success": true,
						"issue":   existing,
					},
				},
			})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, m
}

func TestV230_LinearSyncDryRunPreviewRBACAndRedaction(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(filepath.Join(t.TempDir(), "karon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	seedV230LinearFixture(t, store)

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{})

	// 1. RBAC 403 denial for read-only roles (security_auditor via demo header and viewer via ReadAuthenticator)
	reqDenied := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/linear/sync", strings.NewReader(`{}`))
	reqDenied.Header.Set("X-Karon-Demo-Role", "security_auditor")
	recDenied := httptest.NewRecorder()
	srv.ServeHTTP(recDenied, reqDenied)
	if recDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for security_auditor on Linear sync, got %d: %s", recDenied.Code, recDenied.Body.String())
	}

	srvViewer := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		ReadAuthenticator: func(r *http.Request) (string, *SessionUser, *AccessContext, bool, string) {
			acc := AccessContext{Role: "viewer", CanAdmin: false, CanWriteVEX: false, RBACEnabled: true}
			return DefaultTenantID, &SessionUser{Email: "viewer@acme.test"}, &acc, true, ""
		},
	})
	recViewer := httptest.NewRecorder()
	srvViewer.ServeHTTP(recViewer, httptest.NewRequest(http.MethodPost, "/api/v1/integrations/linear/sync", strings.NewReader(`{}`)))
	if recViewer.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer on Linear sync, got %d: %s", recViewer.Code, recViewer.Body.String())
	}

	// 2. Dry-run preview mode when unconfigured (no API key)
	recDry := httptest.NewRecorder()
	srv.ServeHTTP(recDry, httptest.NewRequest(http.MethodPost, "/api/v1/integrations/linear/sync", strings.NewReader(`{}`)))
	if recDry.Code != http.StatusOK {
		t.Fatalf("dry-run Linear sync returned %d: %s", recDry.Code, recDry.Body.String())
	}
	var dryRes LinearSyncResponse
	if err := json.Unmarshal(recDry.Body.Bytes(), &dryRes); err != nil {
		t.Fatalf("decode dry-run response: %v", err)
	}
	if dryRes.LiveConnected || dryRes.TeamKey != "KAR" || dryRes.CreatedCount != 0 || dryRes.UpdatedCount != 0 {
		t.Fatalf("unexpected dry-run header: %+v", dryRes)
	}
	if !strings.Contains(dryRes.SyncNote, "KARON_LINEAR_API_KEY") {
		t.Fatalf("expected KARON_LINEAR_API_KEY hint in sync_note, got %q", dryRes.SyncNote)
	}
	if len(dryRes.Issues) != 3 {
		t.Fatalf("expected 3 qualifying apps in preview, got %d: %+v", len(dryRes.Issues), dryRes.Issues)
	}

	byApp := map[string]LinearIssuePreview{}
	for _, iss := range dryRes.Issues {
		byApp[iss.AppID] = iss
		if iss.Status != "preview" {
			t.Fatalf("expected status=preview, got %q", iss.Status)
		}
		if !strings.Contains(iss.Description, "<!-- karon-dedup: "+iss.DedupMarker+" -->") {
			t.Fatalf("missing HTML dedup marker in description for %s", iss.AppID)
		}
		if !strings.Contains(iss.Description, "Dedup Key: "+iss.DedupMarker) {
			t.Fatalf("missing visible Dedup Key in description for %s", iss.AppID)
		}
		if !strings.Contains(iss.Description, "renovate.json") || !strings.Contains(iss.Description, "Claude Code Fix Prompt") || !strings.Contains(iss.Description, "GitHub Copilot") {
			t.Fatalf("missing Renovate/Claude/Copilot sections in description for %s", iss.AppID)
		}
		// Secret and raw IP redaction verification across every issue description and title
		for _, canary := range []string{
			"10.42.88.19", "169.254.170.2", "192.168.10.5", "10.20.30.40",
			"fd00:ec2::254", "ghp_1234567890", "ghp_9876543210",
			"supersecretjwtvalue", "s3cr3tpass", "topsecretpw99",
		} {
			if strings.Contains(iss.Description, canary) || strings.Contains(iss.Title, canary) {
				t.Fatalf("Linear issue for %s leaked unsanitized canary %q", iss.AppID, canary)
			}
		}
	}

	// Verify Priority mapping: CRITICAL -> 1 (Urgent), HIGH -> 2 (High)
	if byApp["billing-ledger::prod"].Priority != 1 {
		t.Fatalf("expected Priority=1 (Urgent) for billing-ledger with CRITICAL CVE, got %d", byApp["billing-ledger::prod"].Priority)
	}
	if byApp["checkout-api::prod"].Priority != 2 {
		t.Fatalf("expected Priority=2 (High) for checkout-api with HIGH CVEs, got %d", byApp["checkout-api::prod"].Priority)
	}

	// 3. Verify SIEM audit event recorded
	audits := srv.audit.List("integration.linear.sync", 20, false)
	if len(audits) == 0 {
		t.Fatalf("expected integration.linear.sync audit event, got %+v", srv.audit.List("", 20, false))
	}

	// 4. Team-scoped RBAC: team:payments sees only payments apps and gets 403 for platform app_id
	reqTeam := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/linear/sync", strings.NewReader(`{}`))
	reqTeam.Header.Set("X-Karon-Demo-Role", "team:payments")
	recTeam := httptest.NewRecorder()
	srv.ServeHTTP(recTeam, reqTeam)
	if recTeam.Code != http.StatusOK {
		t.Fatalf("team-scoped Linear sync returned %d: %s", recTeam.Code, recTeam.Body.String())
	}
	var teamRes LinearSyncResponse
	_ = json.Unmarshal(recTeam.Body.Bytes(), &teamRes)
	if len(teamRes.Issues) != 2 {
		t.Fatalf("expected 2 payments issues for team:payments, got %d", len(teamRes.Issues))
	}
	for _, iss := range teamRes.Issues {
		if iss.Team != "payments" {
			t.Fatalf("cross-team leak in Linear sync: %+v", iss)
		}
	}

	reqCross := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/linear/sync", strings.NewReader(`{"app_id":"infra-router::prod"}`))
	reqCross.Header.Set("X-Karon-Demo-Role", "team:payments")
	recCross := httptest.NewRecorder()
	srv.ServeHTTP(recCross, reqCross)
	if recCross.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-team app_id, got %d", recCross.Code)
	}

	// 5. Missing app_id returns 404; bad JSON returns 400
	recMiss := httptest.NewRecorder()
	srv.ServeHTTP(recMiss, httptest.NewRequest(http.MethodPost, "/api/v1/integrations/linear/sync", strings.NewReader(`{"app_id":"missing::prod"}`)))
	if recMiss.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown app_id, got %d", recMiss.Code)
	}
	recBad := httptest.NewRecorder()
	srv.ServeHTTP(recBad, httptest.NewRequest(http.MethodPost, "/api/v1/integrations/linear/sync", strings.NewReader(`{not-json`)))
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed JSON body, got %d", recBad.Code)
	}
}

func TestV230_LinearSyncLiveIdempotencyAuthAndErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, err := OpenStore(filepath.Join(t.TempDir(), "karon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	seedV230LinearFixture(t, store)

	mockSrv, mock := newMockLinearGraphQLServer(t, "lin_api_test_key")
	cfg := LinearConfig{
		APIKey:   "lin_api_test_key",
		TeamKey:  "KAR",
		Endpoint: mockSrv.URL,
	}

	// Pass 1: resolves team KAR -> team-uuid-kar, fetches active issues once, creates issues
	res1, err := store.PushLinearIssuesWithClient(ctx, cfg, "", mockSrv.Client())
	if err != nil {
		t.Fatalf("Pass 1 PushLinearIssuesWithClient failed: %v", err)
	}
	if !res1.LiveConnected || res1.TeamID != "team-uuid-kar" || res1.TeamKey != "KAR" {
		t.Fatalf("unexpected Pass 1 metadata: %+v", res1)
	}
	if res1.CreatedCount != 3 || res1.UpdatedCount != 0 {
		t.Fatalf("expected Pass 1 created=3 updated=0, got created=%d updated=%d", res1.CreatedCount, res1.UpdatedCount)
	}
	for _, iss := range res1.Issues {
		if iss.Status != "created" || iss.IssueID == "" || !strings.HasPrefix(iss.Identifier, "KAR-") || !strings.HasPrefix(iss.IssueURL, "https://linear.app/karon/issue/KAR-") {
			t.Fatalf("unexpected Pass 1 created issue: %+v", iss)
		}
	}
	if mock.teamsCalls != 1 || mock.issuesCalls != 1 || mock.createCalls != 3 || mock.updateCalls != 0 {
		t.Fatalf("unexpected Pass 1 GraphQL call counts: teams=%d issues=%d create=%d update=%d",
			mock.teamsCalls, mock.issuesCalls, mock.createCalls, mock.updateCalls)
	}
	for _, h := range mock.authHeaders {
		if h != "lin_api_test_key" || strings.HasPrefix(strings.ToLower(h), "bearer ") {
			t.Fatalf("expected raw Authorization header 'lin_api_test_key' (no Bearer prefix), got %q", h)
		}
	}

	// Pass 2: idempotently matches dedup marker and updates with ZERO duplicates
	res2, err := store.PushLinearIssuesWithClient(ctx, cfg, "", mockSrv.Client())
	if err != nil {
		t.Fatalf("Pass 2 PushLinearIssuesWithClient failed: %v", err)
	}
	if res2.CreatedCount != 0 || res2.UpdatedCount != 3 {
		t.Fatalf("expected Pass 2 created=0 updated=3, got created=%d updated=%d", res2.CreatedCount, res2.UpdatedCount)
	}
	for _, iss := range res2.Issues {
		if iss.Status != "updated" || !strings.HasPrefix(iss.Identifier, "KAR-") || iss.IssueURL == "" {
			t.Fatalf("unexpected Pass 2 updated issue: %+v", iss)
		}
	}
	if len(mock.issues) != 3 || mock.createCalls != 3 || mock.updateCalls != 3 || mock.issuesCalls != 2 {
		t.Fatalf("expected zero duplicate issues after Pass 2: total=%d create=%d update=%d issuesCalls=%d",
			len(mock.issues), mock.createCalls, mock.updateCalls, mock.issuesCalls)
	}

	// Direct TeamID override skips the teams lookup query
	directCfg := cfg
	directCfg.TeamID = "team-uuid-kar"
	teamsBefore := mock.teamsCalls
	res3, err := store.PushLinearIssuesWithClient(ctx, directCfg, "checkout-api::prod", mockSrv.Client())
	if err != nil || res3.UpdatedCount != 1 || mock.teamsCalls != teamsBefore {
		t.Fatalf("expected direct TeamID override to skip teams query: res=%+v teamsBefore=%d teamsAfter=%d err=%v",
			res3, teamsBefore, mock.teamsCalls, err)
	}

	// GraphQL errors array returns clean error
	mock.mu.Lock()
	mock.forceGQLError = "Rate limit exceeded"
	mock.mu.Unlock()
	if _, err := store.PushLinearIssuesWithClient(ctx, cfg, "checkout-api::prod", mockSrv.Client()); err == nil || !strings.Contains(err.Error(), "Rate limit exceeded") {
		t.Fatalf("expected GraphQL error propagation, got %v", err)
	}

	// HTTP 500 returns clean error
	mock.mu.Lock()
	mock.forceGQLError = ""
	mock.forceHTTPCode = http.StatusInternalServerError
	mock.mu.Unlock()
	if _, err := store.PushLinearIssuesWithClient(ctx, cfg, "checkout-api::prod", mockSrv.Client()); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("expected HTTP 500 error propagation, got %v", err)
	}
}

func TestV230_LinearSyncSSRFRejection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, err := OpenStore(filepath.Join(t.TempDir(), "karon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	seedV230LinearFixture(t, store)

	// Default client (nil) must reject IMDS, RFC1918 private IPs, loopback, localhost, and non-HTTP schemes
	blockedDefault := []string{
		"http://169.254.169.254/latest/meta-data",
		"http://10.0.0.1/graphql",
		"http://192.168.1.50/graphql",
		"http://127.0.0.1:8080/graphql",
		"http://localhost:8080/graphql",
		"http://metadata.google.internal/computeMetadata/v1/",
		"file:///etc/passwd",
	}
	for _, badURL := range blockedDefault {
		_, err := store.PushLinearIssuesWithClient(ctx, LinearConfig{
			APIKey:   "lin_api_test_key",
			TeamKey:  "KAR",
			Endpoint: badURL,
		}, "checkout-api::prod", nil)
		if err == nil {
			t.Fatalf("expected SSRF rejection for Linear endpoint %q (default client)", badURL)
		}
	}

	// Even with a custom HTTP client, IMDS and RFC1918 private IPs must still be rejected
	dummyClient := &http.Client{Timeout: 2 * time.Second}
	for _, badURL := range []string{"http://169.254.169.254/graphql", "http://10.0.0.1/graphql", "file:///etc/passwd"} {
		_, err := store.PushLinearIssuesWithClient(ctx, LinearConfig{
			APIKey:   "lin_api_test_key",
			TeamKey:  "KAR",
			Endpoint: badURL,
		}, "checkout-api::prod", dummyClient)
		if err == nil {
			t.Fatalf("expected SSRF rejection for Linear endpoint %q (custom client)", badURL)
		}
	}
}
