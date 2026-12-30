package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func assertRollupParity(t *testing.T, store *Store, ctx context.Context, label string) {
	t.Helper()

	// 1. Rollup-backed computation
	store.RollupsEnabled = true
	ovRollup, err := store.GetOverview(ctx)
	if err != nil {
		t.Fatalf("[%s] rollup GetOverview: %v", label, err)
	}
	appsRollup, err := store.ListApps(ctx, "", "", "")
	if err != nil {
		t.Fatalf("[%s] rollup ListApps: %v", label, err)
	}
	appsProdRollup, err := store.ListApps(ctx, "prod", "", "")
	if err != nil {
		t.Fatalf("[%s] rollup ListApps(prod): %v", label, err)
	}
	appsTeamRollup, err := store.ListApps(ctx, "", "payments", "")
	if err != nil {
		t.Fatalf("[%s] rollup ListApps(team): %v", label, err)
	}
	appsSearchRollup, err := store.ListApps(ctx, "", "", "checkout")
	if err != nil {
		t.Fatalf("[%s] rollup ListApps(search): %v", label, err)
	}
	topoRollup, err := store.GetServiceTopology(ctx)
	if err != nil {
		t.Fatalf("[%s] rollup GetServiceTopology: %v", label, err)
	}

	// 2. Direct SQL computation
	store.RollupsEnabled = false
	ovDirect, err := store.GetOverview(ctx)
	if err != nil {
		t.Fatalf("[%s] direct GetOverview: %v", label, err)
	}
	appsDirect, err := store.ListApps(ctx, "", "", "")
	if err != nil {
		t.Fatalf("[%s] direct ListApps: %v", label, err)
	}
	appsProdDirect, err := store.ListApps(ctx, "prod", "", "")
	if err != nil {
		t.Fatalf("[%s] direct ListApps(prod): %v", label, err)
	}
	appsTeamDirect, err := store.ListApps(ctx, "", "payments", "")
	if err != nil {
		t.Fatalf("[%s] direct ListApps(team): %v", label, err)
	}
	appsSearchDirect, err := store.ListApps(ctx, "", "", "checkout")
	if err != nil {
		t.Fatalf("[%s] direct ListApps(search): %v", label, err)
	}
	topoDirect, err := store.GetServiceTopology(ctx)
	if err != nil {
		t.Fatalf("[%s] direct GetServiceTopology: %v", label, err)
	}
	store.RollupsEnabled = true

	if !reflect.DeepEqual(ovDirect, ovRollup) {
		b1, _ := json.Marshal(ovDirect)
		b2, _ := json.Marshal(ovRollup)
		t.Fatalf("[%s] Overview parity mismatch:\ndirect=%s\nrollup=%s", label, string(b1), string(b2))
	}
	if !reflect.DeepEqual(appsDirect, appsRollup) {
		b1, _ := json.Marshal(appsDirect)
		b2, _ := json.Marshal(appsRollup)
		t.Fatalf("[%s] ListApps parity mismatch:\ndirect=%s\nrollup=%s", label, string(b1), string(b2))
	}
	if !reflect.DeepEqual(appsProdDirect, appsProdRollup) {
		t.Fatalf("[%s] ListApps(prod) parity mismatch: direct=%+v rollup=%+v", label, appsProdDirect, appsProdRollup)
	}
	if !reflect.DeepEqual(appsTeamDirect, appsTeamRollup) {
		t.Fatalf("[%s] ListApps(team) parity mismatch: direct=%+v rollup=%+v", label, appsTeamDirect, appsTeamRollup)
	}
	if !reflect.DeepEqual(appsSearchDirect, appsSearchRollup) {
		t.Fatalf("[%s] ListApps(search) parity mismatch: direct=%+v rollup=%+v", label, appsSearchDirect, appsSearchRollup)
	}
	if !reflect.DeepEqual(topoDirect, topoRollup) {
		b1, _ := json.Marshal(topoDirect)
		b2, _ := json.Marshal(topoRollup)
		t.Fatalf("[%s] GetServiceTopology parity mismatch:\ndirect=%s\nrollup=%s", label, string(b1), string(b2))
	}
}

func TestV220_RollupsParityAndInvalidation(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()

	// Stage 0: Empty store parity
	assertRollupParity(t, store, ctx, "empty")

	// Stage 1: Snapshot ingestion invalidates & matches direct computation
	snap1 := &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "ag-checkout-01",
		CollectedAt:   now,
		App: model.AppMeta{
			Name:         "checkout-api",
			Environment:  "prod",
			Team:         "payments",
			BusinessUnit: "Commerce",
			Criticality:  "tier-1",
			Tags:         map[string]string{"internet-facing": "true"},
		},
		Host: model.HostInfo{
			Hostname:  "checkout-01.prod",
			MachineID: "mid-checkout-01",
			OS:        "linux",
			OSName:    "Alpine Linux",
			OSVersion: "3.21",
			OSDistro:  "alpine",
			Platform:  "kubernetes",
		},
		Processes: []model.ProcessInfo{{
			PID:            101,
			Name:           "java",
			Runtime:        "java",
			RuntimeVersion: "17.0.9",
			ServedDir:      "/srv/checkout",
			Exposure:       "internet",
			ListeningPorts: []uint32{8080},
			OutboundConns: []model.OutboundConnection{
				{RemoteIP: "10.90.1.10", RemoteHost: "orders-pg.internal", RemotePort: 5432, Protocol: "postgres", State: "ESTABLISHED"},
			},
		}},
		SBOM: model.CycloneDXBOM{
			BOMFormat:   "CycloneDX",
			SpecVersion: "1.5",
			Components: []model.CycloneDXComponent{{
				Type:    "library",
				Name:    "log4j-core",
				Version: "2.14.1",
				PURL:    "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
				Properties: []model.CycloneDXProperty{
					{Name: "karon:ecosystem", Value: "Maven"},
					{Name: "karon:source_dir", Value: "/srv/checkout"},
					{Name: "karon:loaded_in_memory", Value: "true"},
				},
			}},
		},
	}
	if _, err := store.IngestSnapshot(ctx, snap1); err != nil {
		t.Fatalf("IngestSnapshot 1: %v", err)
	}
	assertRollupParity(t, store, ctx, "after-ingest-1")

	// Rollups must now be clean & cached with 1 app
	st, err := store.GetRollupStatus(ctx)
	if err != nil || st.Dirty || !st.Enabled || !st.OverviewCached || !st.TopologyCached || st.AppRollupCount != 1 {
		t.Fatalf("expected clean cached rollup with 1 app, got %+v err=%v", st, err)
	}

	// Stage 1b: Second snapshot marks rollups dirty in O(1) without blocking ingest
	snap2 := *snap1
	snap2.AgentID = "ag-billing-01"
	snap2.App.Name = "billing-worker"
	snap2.App.Environment = "staging"
	snap2.App.Team = "finance"
	snap2.Host.Hostname = "billing-01.staging"
	snap2.Host.MachineID = "mid-billing-01"
	if _, err := store.IngestSnapshot(ctx, &snap2); err != nil {
		t.Fatalf("IngestSnapshot 2: %v", err)
	}
	st, err = store.GetRollupStatus(ctx)
	if err != nil || !st.Dirty || !st.Enabled {
		t.Fatalf("expected dirty+enabled after second ingest, got %+v err=%v", st, err)
	}
	assertRollupParity(t, store, ctx, "after-ingest-2")
	st, err = store.GetRollupStatus(ctx)
	if err != nil || st.Dirty || st.AppRollupCount != 2 {
		t.Fatalf("expected clean cached rollup with 2 apps, got %+v err=%v", st, err)
	}

	// Stage 2: CVE upsert invalidates all rollups & maintains parity
	if err := store.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID:               "CVE-2021-44228",
		Severity:         "CRITICAL",
		CVSSScore:        10.0,
		Summary:          "Log4Shell",
		FixedVersion:     "2.17.1",
		PackageName:      "log4j-core",
		InstalledVersion: "2.14.1",
		PURL:             "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
		Source:           "osv.dev",
		IsKEV:            true,
	}); err != nil {
		t.Fatalf("UpsertVulnerability: %v", err)
	}
	assertRollupParity(t, store, ctx, "after-cve-upsert")

	// Stage 3: VEX suppression invalidates rollups & removes attack path identically
	vexSt, err := store.UpsertVEXStatement(ctx, VEXStatement{
		CVEID:           "CVE-2021-44228",
		AppID:           "checkout-api::prod",
		Status:          "not_affected",
		Justification:   "vulnerable_code_not_in_execute_path",
		ImpactStatement: "JNDI lookup stripped",
		Author:          "appsec@example.org",
	})
	if err != nil {
		t.Fatalf("UpsertVEXStatement: %v", err)
	}
	assertRollupParity(t, store, ctx, "after-vex-upsert")

	// Stage 4: VEX deletion invalidates rollups & restores attack path identically
	if err := store.DeleteVEXStatement(ctx, vexSt.ID); err != nil {
		t.Fatalf("DeleteVEXStatement: %v", err)
	}
	assertRollupParity(t, store, ctx, "after-vex-delete")

	// Stage 5: OTel metrics ingest invalidates topology rollup & matches direct computation
	if _, err := store.UpsertOTelServiceMetrics(ctx, []parsedOTelCandidate{{
		metric: OTelServiceMetric{
			ServiceName:  "checkout-api",
			Environment:  "prod",
			RPS:          620.5,
			ErrorRatePct: 1.4,
			P95LatencyMS: 38.2,
			Source:       "otlp",
		},
	}}); err != nil {
		t.Fatalf("UpsertOTelServiceMetrics: %v", err)
	}
	assertRollupParity(t, store, ctx, "after-otel-ingest")

	// Stage 6: Multi-tenant isolation across rollups
	ctxA := WithTenant(ctx, "tenant-alpha")
	ctxB := WithTenant(ctx, "tenant-beta")
	snapA := *snap1
	snapA.AgentID = "ag-alpha"
	snapA.App.Name = "alpha-only-svc"
	snapA.Host.MachineID = "mid-alpha"
	if _, err := store.IngestSnapshot(ctxA, &snapA); err != nil {
		t.Fatalf("IngestSnapshot tenant-alpha: %v", err)
	}
	snapB := *snap1
	snapB.AgentID = "ag-beta"
	snapB.App.Name = "beta-only-svc"
	snapB.Host.MachineID = "mid-beta"
	if _, err := store.IngestSnapshot(ctxB, &snapB); err != nil {
		t.Fatalf("IngestSnapshot tenant-beta: %v", err)
	}
	assertRollupParity(t, store, ctxA, "tenant-alpha")
	assertRollupParity(t, store, ctxB, "tenant-beta")

	appsA, _ := store.ListApps(ctxA, "", "", "")
	appsB, _ := store.ListApps(ctxB, "", "", "")
	if len(appsA) != 1 || appsA[0].Name != "alpha-only-svc" {
		t.Fatalf("tenant-alpha rollup leaked or wrong: %+v", appsA)
	}
	if len(appsB) != 1 || appsB[0].Name != "beta-only-svc" {
		t.Fatalf("tenant-beta rollup leaked or wrong: %+v", appsB)
	}

	// Stage 7: Admin HTTP endpoints (/api/v1/admin/rollups/status & /refresh) + RBAC
	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		Auth: NewAuthManager(GoogleAuthConfig{DemoMode: true}),
	})
	defer srv.Close()

	// Non-admin rejected with 403
	for _, ep := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/admin/rollups/status"},
		{http.MethodPost, "/api/v1/admin/rollups/refresh"},
	} {
		req := httptest.NewRequest(ep.method, ep.path, nil)
		req.Header.Set("X-Karon-Demo-Role", "security_auditor")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for security_auditor on %s %s, got %d", ep.method, ep.path, rec.Code)
		}
	}

	// Admin refresh returns 200 with refresh_duration_ms present
	reqRef := httptest.NewRequest(http.MethodPost, "/api/v1/admin/rollups/refresh", nil)
	recRef := httptest.NewRecorder()
	srv.ServeHTTP(recRef, reqRef)
	if recRef.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/admin/rollups/refresh status=%d body=%s", recRef.Code, recRef.Body.String())
	}
	var refResp RollupStatusResponse
	if err := json.Unmarshal(recRef.Body.Bytes(), &refResp); err != nil {
		t.Fatalf("decode refresh response: %v", err)
	}
	if !refResp.Enabled || refResp.Dirty || !refResp.OverviewCached || !refResp.TopologyCached || refResp.RefreshDurationMS == nil || refResp.RefreshedAt == "" {
		t.Fatalf("unexpected refresh response: %+v", refResp)
	}

	reqSt := httptest.NewRequest(http.MethodGet, "/api/v1/admin/rollups/status", nil)
	recSt := httptest.NewRecorder()
	srv.ServeHTTP(recSt, reqSt)
	if recSt.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/admin/rollups/status status=%d body=%s", recSt.Code, recSt.Body.String())
	}
	var stResp RollupStatusResponse
	_ = json.Unmarshal(recSt.Body.Bytes(), &stResp)
	if !stResp.Enabled || stResp.Dirty || stResp.AppRollupCount != 2 {
		t.Fatalf("unexpected status response: %+v", stResp)
	}
}

func TestV220_OTelIngestFormatsCorrelationAndSanitization(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()

	// Seed two apps on different teams
	for _, a := range []struct {
		name, env, team, host string
	}{
		{"order-fulfilment-api", "prod", "fulfilment-eng", "h-fulfil-1"},
		{"warehouse-erp-legacy", "prod", "supply-chain", "h-erp-1"},
	} {
		if _, err := store.IngestSnapshot(ctx, &model.Snapshot{
			SchemaVersion: "1.0",
			AgentID:       "ag-" + a.name,
			CollectedAt:   now,
			App:           model.AppMeta{Name: a.name, Environment: a.env, Team: a.team},
			Host:          model.HostInfo{Hostname: a.host, MachineID: a.host, OS: "linux", Platform: "kubernetes"},
			Processes:     []model.ProcessInfo{{PID: 100, Name: "java", Runtime: "java", RuntimeVersion: "21.0.5", ServedDir: "/srv/" + a.name}},
		}); err != nil {
			t.Fatalf("seed %s: %v", a.name, err)
		}
	}

	// 1. Auth enforcement when APIKey is configured
	authedSrv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		APIKey: "ingest-secret-token",
	})
	defer authedSrv.Close()

	simpleBody := `{"services":[{"service_name":"order_fulfilment_api","environment":"prod","rps":425.5,"error_rate":1.75,"p95_latency_ms":52.4,"source":"otel-collector"}]}`

	// Missing token -> 401
	reqNoAuth := httptest.NewRequest(http.MethodPost, "/api/v1/otel/metrics", strings.NewReader(simpleBody))
	recNoAuth := httptest.NewRecorder()
	authedSrv.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without API key, got %d: %s", recNoAuth.Code, recNoAuth.Body.String())
	}

	// Wrong token -> 401
	reqBadAuth := httptest.NewRequest(http.MethodPost, "/api/v1/otel/metrics", strings.NewReader(simpleBody))
	reqBadAuth.Header.Set("Authorization", "Bearer wrong-token")
	recBadAuth := httptest.NewRecorder()
	authedSrv.ServeHTTP(recBadAuth, reqBadAuth)
	if recBadAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong API key, got %d", recBadAuth.Code)
	}

	// Valid Bearer API key -> 200 + normalized slug correlation (order_fulfilment_api -> order-fulfilment-api::prod)
	reqGood := httptest.NewRequest(http.MethodPost, "/api/v1/otel/metrics", strings.NewReader(simpleBody))
	reqGood.Header.Set("Authorization", "Bearer ingest-secret-token")
	recGood := httptest.NewRecorder()
	authedSrv.ServeHTTP(recGood, reqGood)
	if recGood.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid API key, got %d: %s", recGood.Code, recGood.Body.String())
	}
	var ingestResp OTelIngestResponse
	if err := json.Unmarshal(recGood.Body.Bytes(), &ingestResp); err != nil {
		t.Fatalf("decode simple ingest response: %v", err)
	}
	if ingestResp.Ingested != 1 || ingestResp.Correlated != 1 || ingestResp.Services[0].AppID != "order-fulfilment-api::prod" {
		t.Fatalf("unexpected slug correlation result: %+v", ingestResp)
	}
	if ingestResp.Services[0].ErrorRatePct != 1.75 || ingestResp.Services[0].TrafficTier != "high" {
		t.Fatalf("unexpected error_rate alias / tier: %+v", ingestResp.Services[0])
	}

	// 2. Standard OTLP/HTTP JSON (`resourceMetrics`) with sum (10s window, 200 vs 500) + histogram (seconds -> ms)
	tStart := time.Now().UTC().Add(-10 * time.Second).UnixNano()
	tEnd := time.Now().UTC().UnixNano()
	otlpPayload := map[string]any{
		"resourceMetrics": []map[string]any{{
			"resource": map[string]any{
				"attributes": []map[string]any{
					{"key": "service.name", "value": map[string]any{"stringValue": "warehouse-erp-legacy"}},
					{"key": "deployment.environment", "value": map[string]any{"stringValue": "prod"}},
				},
			},
			"scopeMetrics": []map[string]any{{
				"metrics": []map[string]any{
					{
						"name": "http.server.requests",
						"sum": map[string]any{
							"dataPoints": []map[string]any{
								{
									"startTimeUnixNano": tStart,
									"timeUnixNano":      tEnd,
									"asInt":             "1900",
									"attributes": []map[string]any{
										{"key": "http.response.status_code", "value": map[string]any{"intValue": "200"}},
									},
								},
								{
									"startTimeUnixNano": tStart,
									"timeUnixNano":      tEnd,
									"asInt":             "100",
									"attributes": []map[string]any{
										{"key": "http.response.status_code", "value": map[string]any{"intValue": "500"}},
									},
								},
							},
						},
					},
					{
						"name": "http.server.request.duration",
						"unit": "s",
						"histogram": map[string]any{
							"dataPoints": []map[string]any{{
								"startTimeUnixNano": tStart,
								"timeUnixNano":      tEnd,
								"count":             "100",
								"explicitBounds":    []float64{0.05, 0.1, 0.25, 0.5, 1.0},
								"bucketCounts":      []string{"50", "30", "10", "5", "5", "0"},
							}},
						},
					},
				},
			}},
		}},
	}
	otlpRaw, _ := json.Marshal(otlpPayload)
	reqOTLP := httptest.NewRequest(http.MethodPost, "/api/v1/otel/metrics", bytes.NewReader(otlpRaw))
	reqOTLP.Header.Set("Authorization", "Bearer ingest-secret-token")
	recOTLP := httptest.NewRecorder()
	authedSrv.ServeHTTP(recOTLP, reqOTLP)
	if recOTLP.Code != http.StatusOK {
		t.Fatalf("OTLP ingest status=%d body=%s", recOTLP.Code, recOTLP.Body.String())
	}
	var otlpResp OTelIngestResponse
	_ = json.Unmarshal(recOTLP.Body.Bytes(), &otlpResp)
	if otlpResp.Ingested != 1 || otlpResp.Correlated != 1 || otlpResp.Services[0].AppID != "warehouse-erp-legacy::prod" {
		t.Fatalf("unexpected OTLP correlation: %+v", otlpResp)
	}
	// 2000 requests over 10s = 200 rps; 100/2000 = 5.0% error rate; p95 bucket at rank 95 -> 0.5s = 500ms
	if otlpResp.Services[0].RPS < 199 || otlpResp.Services[0].RPS > 201 {
		t.Fatalf("expected ~200 RPS from 2000 req / 10s, got %.2f", otlpResp.Services[0].RPS)
	}
	if otlpResp.Services[0].ErrorRatePct < 4.9 || otlpResp.Services[0].ErrorRatePct > 5.1 {
		t.Fatalf("expected 5.0%% error rate, got %.2f", otlpResp.Services[0].ErrorRatePct)
	}
	if otlpResp.Services[0].P95LatencyMS < 450 || otlpResp.Services[0].P95LatencyMS > 550 {
		t.Fatalf("expected ~500ms p95 latency from histogram, got %.2f", otlpResp.Services[0].P95LatencyMS)
	}

	// 3. Canary secret & IP sanitization + error clamping + negative rejection
	canaryBody := `{"services":[{"service_name":"worker-10.99.88.77-ghp_1234567890abcdef1234567890abcdef","rps":15,"error_rate_pct":250,"p95_latency_ms":12,"source":"password=supersecret_val"}]}`
	reqCanary := httptest.NewRequest(http.MethodPost, "/api/v1/otel/metrics", strings.NewReader(canaryBody))
	reqCanary.Header.Set("Authorization", "Bearer ingest-secret-token")
	recCanary := httptest.NewRecorder()
	authedSrv.ServeHTTP(recCanary, reqCanary)
	if recCanary.Code != http.StatusOK {
		t.Fatalf("canary ingest status=%d body=%s", recCanary.Code, recCanary.Body.String())
	}
	bodyStr := recCanary.Body.String()
	for _, leak := range []string{"10.99.88.77", "ghp_1234567890abcdef1234567890abcdef", "supersecret_val"} {
		if strings.Contains(bodyStr, leak) {
			t.Fatalf("canary %q leaked in OTel ingest response: %s", leak, bodyStr)
		}
	}
	var canaryResp OTelIngestResponse
	_ = json.Unmarshal(recCanary.Body.Bytes(), &canaryResp)
	if canaryResp.Services[0].ErrorRatePct != 100 {
		t.Fatalf("expected error_rate_pct clamped to 100, got %.2f", canaryResp.Services[0].ErrorRatePct)
	}

	// Negative RPS rejected with 400
	reqNeg := httptest.NewRequest(http.MethodPost, "/api/v1/otel/metrics", strings.NewReader(`{"services":[{"service_name":"bad-svc","rps":-5}]}`))
	reqNeg.Header.Set("Authorization", "Bearer ingest-secret-token")
	recNeg := httptest.NewRecorder()
	authedSrv.ServeHTTP(recNeg, reqNeg)
	if recNeg.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative RPS, got %d", recNeg.Code)
	}

	// 4. RBAC team scoping on GET /api/v1/otel/services
	demoSrv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		Auth: NewAuthManager(GoogleAuthConfig{DemoMode: true}),
	})
	defer demoSrv.Close()

	reqAdminList := httptest.NewRequest(http.MethodGet, "/api/v1/otel/services", nil)
	recAdminList := httptest.NewRecorder()
	demoSrv.ServeHTTP(recAdminList, reqAdminList)
	var adminList OTelServicesResponse
	_ = json.Unmarshal(recAdminList.Body.Bytes(), &adminList)
	if adminList.Total != 3 || adminList.CorrelatedCount != 2 || adminList.HighTrafficCount != 2 || adminList.TTLSeconds != 3600 {
		t.Fatalf("unexpected admin OTel list: %+v", adminList)
	}

	reqTeamList := httptest.NewRequest(http.MethodGet, "/api/v1/otel/services", nil)
	reqTeamList.Header.Set("X-Karon-Demo-Role", "team:fulfilment-eng")
	recTeamList := httptest.NewRecorder()
	demoSrv.ServeHTTP(recTeamList, reqTeamList)
	var teamList OTelServicesResponse
	_ = json.Unmarshal(recTeamList.Body.Bytes(), &teamList)
	if teamList.Total != 1 || teamList.Services[0].AppID != "order-fulfilment-api::prod" {
		t.Fatalf("team RBAC leaked services outside fulfilment-eng: %+v", teamList)
	}

	// 5. Staleness TTL pruning excludes stale rows from both ListOTelServices and Topology
	store.OTelMetricsTTL = 10 * time.Minute
	staleTS := time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339)
	if _, err := store.UpsertOTelServiceMetrics(ctx, []parsedOTelCandidate{{
		metric: OTelServiceMetric{
			ServiceName: "warehouse-erp-legacy",
			Environment: "prod",
			RPS:         999,
			Source:      "otlp",
			UpdatedAt:   staleTS,
		},
	}}); err != nil {
		t.Fatalf("upsert stale metric: %v", err)
	}
	afterStale, err := store.ListOTelServices(ctx, AccessContext{})
	if err != nil {
		t.Fatalf("ListOTelServices after stale: %v", err)
	}
	for _, svc := range afterStale.Services {
		if svc.ServiceName == "warehouse-erp-legacy" {
			t.Fatalf("stale service should have been excluded by TTL=%s: %+v", store.OTelMetricsTTL, svc)
		}
	}
	topoAfterStale, err := store.GetServiceTopology(ctx)
	if err != nil {
		t.Fatalf("GetServiceTopology after stale: %v", err)
	}
	if topoAfterStale.OTelCorrelatedCount != 1 {
		t.Fatalf("expected OTelCorrelatedCount=1 after stale exclusion, got %d", topoAfterStale.OTelCorrelatedCount)
	}
}

func TestV220_AttackPathOTelTrafficRankingInvariant(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()

	// Name the idle service alphabetically BEFORE the high-traffic service ("alpha-idle-api" vs "zeta-busy-api")
	// so alphabetical tie-breaking would put idle first unless traffic ranking strictly elevates busy!
	for _, app := range []struct {
		name, host string
	}{
		{"alpha-idle-api", "host-alpha-idle"},
		{"zeta-busy-api", "host-zeta-busy"},
	} {
		if _, err := store.IngestSnapshot(ctx, &model.Snapshot{
			SchemaVersion: "1.0",
			AgentID:       "ag-" + app.name,
			CollectedAt:   now,
			App: model.AppMeta{
				Name:        app.name,
				Environment: "prod",
				Team:        "platform",
				Criticality: "tier-1",
				Tags:        map[string]string{"internet-facing": "true"},
			},
			Host: model.HostInfo{Hostname: app.host, MachineID: app.host, OS: "linux", Platform: "kubernetes"},
			Processes: []model.ProcessInfo{{
				PID:            200,
				Name:           "java",
				Runtime:        "java",
				RuntimeVersion: "17.0.9",
				ServedDir:      "/srv/" + app.name,
				Exposure:       "internet",
				ListeningPorts: []uint32{8080},
				OutboundConns: []model.OutboundConnection{
					{RemoteIP: "10.90.5.10", RemoteHost: "payments-pg.internal", RemotePort: 5432, Protocol: "postgres", State: "ESTABLISHED"},
				},
			}},
			SBOM: model.CycloneDXBOM{
				BOMFormat:   "CycloneDX",
				SpecVersion: "1.5",
				Components: []model.CycloneDXComponent{{
					Type:    "library",
					Name:    "log4j-core",
					Version: "2.14.1",
					PURL:    "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
					Properties: []model.CycloneDXProperty{
						{Name: "karon:ecosystem", Value: "Maven"},
						{Name: "karon:source_dir", Value: "/srv/" + app.name},
					},
				}},
			},
		}); err != nil {
			t.Fatalf("IngestSnapshot %s: %v", app.name, err)
		}
	}

	if err := store.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID:               "CVE-2021-44228",
		Severity:         "CRITICAL",
		CVSSScore:        10.0,
		Summary:          "Log4Shell",
		FixedVersion:     "2.17.1",
		PackageName:      "log4j-core",
		InstalledVersion: "2.14.1",
		PURL:             "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
		Source:           "osv.dev",
		IsKEV:            true,
	}); err != nil {
		t.Fatalf("UpsertVulnerability: %v", err)
	}

	if _, err := store.UpsertOTelServiceMetrics(ctx, []parsedOTelCandidate{
		{metric: OTelServiceMetric{ServiceName: "zeta-busy-api", Environment: "prod", RPS: 850, ErrorRatePct: 1.5, P95LatencyMS: 45, Source: "otlp"}},
		{metric: OTelServiceMetric{ServiceName: "alpha-idle-api", Environment: "prod", RPS: 0, ErrorRatePct: 0, P95LatencyMS: 0, Source: "otlp"}},
	}); err != nil {
		t.Fatalf("UpsertOTelServiceMetrics: %v", err)
	}

	topo, err := store.GetServiceTopology(ctx)
	if err != nil {
		t.Fatalf("GetServiceTopology: %v", err)
	}
	if topo.OTelCorrelatedCount != 2 {
		t.Fatalf("expected OTelCorrelatedCount=2, got %d", topo.OTelCorrelatedCount)
	}
	if len(topo.AttackPaths) != 2 {
		t.Fatalf("expected 2 attack paths, got %d: %+v", len(topo.AttackPaths), topo.AttackPaths)
	}
	top := topo.AttackPaths[0]
	second := topo.AttackPaths[1]
	if top.EntryAppID != "zeta-busy-api::prod" {
		t.Fatalf("ATTACK PATH RANKING VIOLATION: expected busy service zeta-busy-api::prod first, got %s (rank=%.2f) ahead of %s (rank=%.2f)",
			top.EntryAppID, top.TrafficRankScore, second.EntryAppID, second.TrafficRankScore)
	}
	if top.Severity != "CRITICAL" || top.EntryRPS != 850 || top.EntryTrafficTier != "high" || top.TrafficRankScore <= second.TrafficRankScore {
		t.Fatalf("unexpected top attack path metadata: top=%+v second=%+v", top, second)
	}
	if !strings.Contains(top.Reason, "live OTel: 850.0 req/s") {
		t.Fatalf("expected live OTel context in top AttackPath.Reason, got %q", top.Reason)
	}
	if second.EntryAppID != "alpha-idle-api::prod" || second.EntryRPS != 0 || second.EntryTrafficTier != "idle" {
		t.Fatalf("unexpected second (idle) attack path: %+v", second)
	}

	// Verify MCP karon_get_attack_paths surfaces otel_correlated_count & traffic fields
	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{})
	defer srv.Close()
	mcpReq := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"karon_get_attack_paths","arguments":{}}}`))
	mcpRec := httptest.NewRecorder()
	srv.ServeHTTP(mcpRec, mcpReq)
	if mcpRec.Code != http.StatusOK {
		t.Fatalf("MCP status=%d body=%s", mcpRec.Code, mcpRec.Body.String())
	}
	mcpBody := mcpRec.Body.String()
	for _, want := range []string{"otel_correlated_count", "entry_rps", "traffic_rank_score", "zeta-busy-api"} {
		if !strings.Contains(mcpBody, want) {
			t.Fatalf("MCP karon_get_attack_paths missing %q: %s", want, mcpBody)
		}
	}
}

func TestV220_SchemaMigrationAndPostgresRLSParity(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	if ver := store.SchemaVersion(context.Background()); ver != CurrentSchemaVersion || ver < 16 {
		t.Fatalf("expected schema version %d (>=16), got %d", CurrentSchemaVersion, ver)
	}

	rlsDDL := strings.Join(GeneratePostgresRLSDDL(), "\n")
	for _, tbl := range []string{"fleet_overview_rollups", "app_summary_rollups", "topology_rollups", "otel_service_metrics"} {
		if !strings.Contains(rlsDDL, "ALTER TABLE "+tbl+" ENABLE ROW LEVEL SECURITY") ||
			!strings.Contains(rlsDDL, "ALTER TABLE "+tbl+" FORCE ROW LEVEL SECURITY") {
			t.Fatalf("missing Postgres RLS DDL for table %s", tbl)
		}
	}

	for _, dialect := range []dbDialect{dialectSQLite, dialectPostgres} {
		joined := strings.Join(schemaStatements(dialect), "\n")
		for _, idx := range []string{
			"idx_processes_app_host",
			"idx_processes_host",
			"idx_components_tenant_app_purl",
			"idx_components_tenant_purl",
			"idx_service_edges_tenant_source_app",
			"idx_security_findings_tenant_app_sev",
			"idx_comp_vulns_purl_vuln",
			"idx_otel_service_metrics_app",
			"idx_otel_service_metrics_updated",
		} {
			if !strings.Contains(joined, idx) {
				t.Fatalf("dialect %s missing index %s", dialect, idx)
			}
		}
	}
}

func TestV220_DemoSeedOTelAndRollups(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	if err := SeedDemoData(ctx, store); err != nil {
		t.Fatalf("SeedDemoData: %v", err)
	}

	otelResp, err := store.ListOTelServices(ctx, AccessContext{})
	if err != nil {
		t.Fatalf("ListOTelServices: %v", err)
	}
	if otelResp.CorrelatedCount < 5 || otelResp.HighTrafficCount < 3 {
		t.Fatalf("expected seeded demo OTel services (>=5 correlated, >=3 high traffic), got %+v", otelResp)
	}

	topo, err := store.GetServiceTopology(ctx)
	if err != nil {
		t.Fatalf("GetServiceTopology: %v", err)
	}
	if topo.OTelCorrelatedCount < 5 {
		t.Fatalf("expected demo topology OTelCorrelatedCount >= 5, got %d", topo.OTelCorrelatedCount)
	}
	if len(topo.AttackPaths) == 0 || topo.AttackPaths[0].EntryRPS <= 0 {
		t.Fatalf("expected demo top attack path to have live OTel RPS > 0, got %+v", topo.AttackPaths)
	}
}

func TestV220_OTelUpdatedAtSanitizationAndFailClosedTTL(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "ag-otel-sec-01",
		CollectedAt:   now,
		App:           model.AppMeta{Name: "svc-test", Environment: "prod", Team: "sec-ops"},
		Host:          model.HostInfo{Hostname: "h-otel-sec-01", MachineID: "h-otel-sec-01", OS: "linux", Platform: "kubernetes"},
		Processes:     []model.ProcessInfo{{PID: 10, Name: "go", Runtime: "go", RuntimeVersion: "1.24.0", ServedDir: "/srv/svc-test"}},
	}); err != nil {
		t.Fatalf("IngestSnapshot: %v", err)
	}

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		APIKey: "test-key",
	})
	defer srv.Close()

	// 1. Malformed updated_at carrying raw IP + GitHub PAT must be replaced with valid RFC3339 server time (zero leak)
	canaryPayload := `{"services":[{"service_name":"svc-test","rps":42,"updated_at":"never-expire-10.99.88.77-ghp_1234567890abcdef1234567890abcdef"}]}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/otel/metrics", strings.NewReader(canaryPayload))
	req.Header.Set("Authorization", "Bearer test-key")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for normalized updated_at, got %d: %s", rec.Code, rec.Body.String())
	}
	rawBody := rec.Body.String()
	for _, forbidden := range []string{"never-expire", "10.99.88.77", "ghp_1234567890abcdef1234567890abcdef"} {
		if strings.Contains(rawBody, forbidden) {
			t.Fatalf("raw updated_at content %q leaked in ingest response: %s", forbidden, rawBody)
		}
	}
	var ingestResp OTelIngestResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &ingestResp); err != nil {
		t.Fatalf("decode ingest response: %v", err)
	}
	parsedTS, err := time.Parse(time.RFC3339, ingestResp.Services[0].UpdatedAt)
	if err != nil {
		t.Fatalf("expected valid RFC3339 updated_at, got %q: %v", ingestResp.Services[0].UpdatedAt, err)
	}
	if time.Since(parsedTS).Abs() > 10*time.Second {
		t.Fatalf("expected normalized updated_at near server now, got %s", parsedTS)
	}

	// 2. Far-future updated_at must be clamped to server now (cannot bypass TTL)
	futurePayload := `{"services":[{"service_name":"svc-future","rps":88,"updated_at":"2099-01-01T00:00:00Z"}]}`
	reqFut := httptest.NewRequest(http.MethodPost, "/api/v1/otel/metrics", strings.NewReader(futurePayload))
	reqFut.Header.Set("Authorization", "Bearer test-key")
	recFut := httptest.NewRecorder()
	srv.ServeHTTP(recFut, reqFut)
	if recFut.Code != http.StatusOK {
		t.Fatalf("expected 200 for clamped future updated_at, got %d: %s", recFut.Code, recFut.Body.String())
	}
	var futResp OTelIngestResponse
	if err := json.Unmarshal(recFut.Body.Bytes(), &futResp); err != nil {
		t.Fatalf("decode future ingest response: %v", err)
	}
	futTS, err := time.Parse(time.RFC3339, futResp.Services[0].UpdatedAt)
	if err != nil {
		t.Fatalf("expected valid RFC3339 for future clamped timestamp, got %q: %v", futResp.Services[0].UpdatedAt, err)
	}
	if futTS.After(time.Now().UTC().Add(10 * time.Second)) {
		t.Fatalf("future updated_at was not clamped to server now: got %s", futTS)
	}

	// 3. Both normalized entries expire cleanly under TTL
	store.OTelMetricsTTL = 1 * time.Second
	time.Sleep(1150 * time.Millisecond)
	listResp, err := store.ListOTelServices(ctx, AccessContext{})
	if err != nil {
		t.Fatalf("ListOTelServices after TTL expiry: %v", err)
	}
	if listResp.Total != 0 {
		t.Fatalf("expected 0 active OTel services after TTL expiry, got %d: %+v", listResp.Total, listResp.Services)
	}
	topo, err := store.GetServiceTopology(ctx)
	if err != nil {
		t.Fatalf("GetServiceTopology after TTL expiry: %v", err)
	}
	if topo.OTelCorrelatedCount != 0 {
		t.Fatalf("expected OTelCorrelatedCount=0 after TTL expiry, got %d", topo.OTelCorrelatedCount)
	}

	// 4. Fail-closed TTL: corrupt/unparseable DB timestamp must be treated as expired (never immortal)
	store.OTelMetricsTTL = 1 * time.Hour
	if _, err := store.exec(ctx, `
		INSERT INTO otel_service_metrics (
			tenant_id, service_name, app_id, environment, rps, error_rate_pct, p95_latency_ms, source, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(tenant_id, service_name) DO UPDATE SET updated_at = excluded.updated_at
	`, DefaultTenantID, "svc-test", "svc-test::prod", "prod", 500.0, 0.0, 10.0, "corrupt", "not-a-valid-rfc3339-ts"); err != nil {
		t.Fatalf("insert corrupt updated_at row: %v", err)
	}
	store.MarkRollupsDirty(ctx)
	listCorrupt, err := store.ListOTelServices(ctx, AccessContext{})
	if err != nil {
		t.Fatalf("ListOTelServices with corrupt timestamp: %v", err)
	}
	for _, svc := range listCorrupt.Services {
		if svc.ServiceName == "svc-test" {
			t.Fatalf("fail-closed violation: corrupt timestamp row was returned by ListOTelServices: %+v", svc)
		}
	}
	topoCorrupt, err := store.GetServiceTopology(ctx)
	if err != nil {
		t.Fatalf("GetServiceTopology with corrupt timestamp: %v", err)
	}
	if topoCorrupt.OTelCorrelatedCount != 0 {
		t.Fatalf("fail-closed violation: corrupt timestamp row remained active in topology (count=%d)", topoCorrupt.OTelCorrelatedCount)
	}
}

func TestV220_OTelIngestRequireAgentMTLSWithoutAPIKey(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	// mTLS-only mode: RequireAgentMTLS=true, APIKey="", Auth disabled, ReadAPIKey=""
	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		RequireAgentMTLS: true,
	})
	defer srv.Close()

	payload := `{"services":[{"service_name":"svc-mtls","rps":120}]}`

	// 1. Missing client certificate MUST be rejected with 401 Unauthorized (never fall through to Open/Demo mode)
	reqNoCert := httptest.NewRequest(http.MethodPost, "/api/v1/otel/metrics", strings.NewReader(payload))
	recNoCert := httptest.NewRecorder()
	srv.ServeHTTP(recNoCert, reqNoCert)
	if recNoCert.Code != http.StatusUnauthorized {
		t.Fatalf("mTLS-only bypass: expected 401 without client cert when RequireAgentMTLS=true and APIKey='', got %d: %s", recNoCert.Code, recNoCert.Body.String())
	}

	// 2. Verified client certificate MUST succeed (200 OK) and audit mtls:<CN>
	leafCert := &x509.Certificate{
		Subject:      pkix.Name{CommonName: "otel-collector-prod"},
		SerialNumber: big.NewInt(42),
		NotAfter:     time.Now().UTC().Add(30 * 24 * time.Hour),
	}
	reqWithCert := httptest.NewRequest(http.MethodPost, "/api/v1/otel/metrics", strings.NewReader(payload))
	reqWithCert.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{leafCert},
		VerifiedChains:   [][]*x509.Certificate{{leafCert}},
	}
	recWithCert := httptest.NewRecorder()
	srv.ServeHTTP(recWithCert, reqWithCert)
	if recWithCert.Code != http.StatusOK {
		t.Fatalf("expected 200 with verified mTLS client cert in mTLS-only mode, got %d: %s", recWithCert.Code, recWithCert.Body.String())
	}
	events := srv.audit.List("", 10, false)
	foundIngestAudit := false
	foundDeniedAudit := false
	for _, ev := range events {
		if ev.Action == "otel.metrics_ingested" && ev.Actor == "mtls:otel-collector-prod" {
			foundIngestAudit = true
		}
		if ev.Action == "auth.denied" && ev.Target == "POST /api/v1/otel/metrics" {
			foundDeniedAudit = true
		}
	}
	if !foundDeniedAudit {
		t.Fatalf("expected auth.denied audit event for missing mTLS cert, got %+v", events)
	}
	if !foundIngestAudit {
		t.Fatalf("expected otel.metrics_ingested audit event with actor mtls:otel-collector-prod, got %+v", events)
	}

	// 3. RequireAgentMTLS=true WITH APIKey requires BOTH verified cert AND valid Bearer token
	bothSrv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		RequireAgentMTLS: true,
		APIKey:           "dual-key",
	})
	defer bothSrv.Close()

	// Valid Bearer but no cert -> 401
	reqBearerOnly := httptest.NewRequest(http.MethodPost, "/api/v1/otel/metrics", strings.NewReader(payload))
	reqBearerOnly.Header.Set("Authorization", "Bearer dual-key")
	recBearerOnly := httptest.NewRecorder()
	bothSrv.ServeHTTP(recBearerOnly, reqBearerOnly)
	if recBearerOnly.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when Bearer valid but mTLS cert missing, got %d", recBearerOnly.Code)
	}

	// Valid cert but missing Bearer -> 401
	reqCertOnly := httptest.NewRequest(http.MethodPost, "/api/v1/otel/metrics", strings.NewReader(payload))
	reqCertOnly.TLS = reqWithCert.TLS
	recCertOnly := httptest.NewRecorder()
	bothSrv.ServeHTTP(recCertOnly, reqCertOnly)
	if recCertOnly.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when mTLS cert valid but Bearer missing, got %d", recCertOnly.Code)
	}

	// Valid cert + valid Bearer -> 200
	reqBoth := httptest.NewRequest(http.MethodPost, "/api/v1/otel/metrics", strings.NewReader(payload))
	reqBoth.TLS = reqWithCert.TLS
	reqBoth.Header.Set("Authorization", "Bearer dual-key")
	recBoth := httptest.NewRecorder()
	bothSrv.ServeHTTP(recBoth, reqBoth)
	if recBoth.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid mTLS cert + Bearer token, got %d: %s", recBoth.Code, recBoth.Body.String())
	}
}

func TestV220_OTelHardeningGzip413GaugeNegativeAndMultiTenantRollups(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		APIKey: "hardening-key",
	})
	defer srv.Close()

	// 1. Wire-truncated gzip stream (>4 MiB compressed wire size) must return 413, not 400
	var gzBuf bytes.Buffer
	gw, _ := gzip.NewWriterLevel(&gzBuf, gzip.NoCompression)
	rawChunk := make([]byte, maxOTelBodyBytes+64*1024)
	for i := range rawChunk {
		rawChunk[i] = byte((i*31 + 7) & 0xff)
	}
	_, _ = gw.Write(rawChunk)
	_ = gw.Close()
	if int64(gzBuf.Len()) <= maxOTelBodyBytes {
		t.Fatalf("expected compressed wire payload > %d bytes, got %d", maxOTelBodyBytes, gzBuf.Len())
	}
	reqGz := httptest.NewRequest(http.MethodPost, "/api/v1/otel/metrics", bytes.NewReader(gzBuf.Bytes()))
	reqGz.Header.Set("Authorization", "Bearer hardening-key")
	reqGz.Header.Set("Content-Encoding", "gzip")
	recGz := httptest.NewRecorder()
	srv.ServeHTTP(recGz, reqGz)
	if recGz.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for wire-truncated >4 MiB gzip payload, got %d: %s", recGz.Code, recGz.Body.String())
	}

	// 2. OTLP Gauge negative latency datapoint followed by positive datapoint must still be rejected (400)
	negGaugeLat := `{"resourceMetrics":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"svc-gauge"}}]},"scopeMetrics":[{"metrics":[{"name":"http.server.request.duration","unit":"ms","gauge":{"dataPoints":[{"asDouble":-5.0},{"asDouble":25.0}]}}]}]}]}`
	reqNegLat := httptest.NewRequest(http.MethodPost, "/api/v1/otel/metrics", strings.NewReader(negGaugeLat))
	reqNegLat.Header.Set("Authorization", "Bearer hardening-key")
	recNegLat := httptest.NewRecorder()
	srv.ServeHTTP(recNegLat, reqNegLat)
	if recNegLat.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative Gauge latency followed by positive datapoint, got %d: %s", recNegLat.Code, recNegLat.Body.String())
	}

	// OTLP Gauge negative RPS datapoint followed by positive datapoint must still be rejected (400)
	negGaugeRPS := `{"resourceMetrics":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"svc-gauge"}}]},"scopeMetrics":[{"metrics":[{"name":"http.server.rps","gauge":{"dataPoints":[{"asDouble":-10.0},{"asDouble":40.0}]}}]}]}]}`
	reqNegRPS := httptest.NewRequest(http.MethodPost, "/api/v1/otel/metrics", strings.NewReader(negGaugeRPS))
	reqNegRPS.Header.Set("Authorization", "Bearer hardening-key")
	recNegRPS := httptest.NewRecorder()
	srv.ServeHTTP(recNegRPS, reqNegRPS)
	if recNegRPS.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative Gauge RPS followed by positive datapoint, got %d: %s", recNegRPS.Code, recNegRPS.Body.String())
	}

	// 3. MarkRollupsDirtyForTenants cleanly invalidates targeted tenants while leaving others clean
	ctxA := WithTenant(context.Background(), "tenant-a")
	ctxB := WithTenant(context.Background(), "tenant-b")
	ctxC := WithTenant(context.Background(), "tenant-c")
	for _, tc := range []struct {
		ctx context.Context
		app string
	}{
		{ctxA, "app-a"},
		{ctxB, "app-b"},
		{ctxC, "app-c"},
	} {
		if _, err := store.IngestSnapshot(tc.ctx, &model.Snapshot{
			SchemaVersion: "1.0",
			AgentID:       "ag-" + tc.app,
			CollectedAt:   time.Now().UTC(),
			App:           model.AppMeta{Name: tc.app, Environment: "prod"},
			Host:          model.HostInfo{Hostname: "h-" + tc.app, MachineID: "m-" + tc.app, OS: "linux", Platform: "kubernetes"},
		}); err != nil {
			t.Fatalf("seed %s: %v", tc.app, err)
		}
		if _, err := store.RefreshRollups(tc.ctx); err != nil {
			t.Fatalf("RefreshRollups %s: %v", tc.app, err)
		}
	}
	store.MarkRollupsDirtyForTenants(context.Background(), []string{"tenant-a", "tenant-b", "tenant-a"})
	stA, _ := store.GetRollupStatus(ctxA)
	stB, _ := store.GetRollupStatus(ctxB)
	stC, _ := store.GetRollupStatus(ctxC)
	if !stA.Dirty || !stB.Dirty || stC.Dirty {
		t.Fatalf("unexpected MarkRollupsDirtyForTenants state: A=%+v B=%+v C=%+v", stA, stB, stC)
	}
}
