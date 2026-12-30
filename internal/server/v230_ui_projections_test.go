package server

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func TestV230StaticImportProjectionAcrossViewsRBACAndLatestSnapshot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := OpenStore(filepath.Join(t.TempDir(), "v230-static.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer st.Close()

	axiosPURL := "pkg:npm/axios@1.5.1"
	lodashPURL := "pkg:npm/lodash@4.17.20"
	now := time.Now().UTC()

	// Team A: axios is statically imported (NOT loaded in memory), lodash is on-disk only.
	paymentsSnap := func(ts time.Time, axiosImported bool) *model.Snapshot {
		axiosProps := []model.CycloneDXProperty{
			{Name: "karon:ecosystem", Value: "npm"},
			{Name: "karon:source_dir", Value: "/app/payments-web"},
			{Name: "karon:app", Value: "payments-web"},
		}
		if axiosImported {
			axiosProps = append(axiosProps,
				model.CycloneDXProperty{Name: "karon:statically_imported", Value: "true"},
				model.CycloneDXProperty{Name: "karon:reachability_evidence", Value: "entrypoint_import_graph"},
			)
		}
		return &model.Snapshot{
			AgentID:     "agent-pay-web",
			CollectedAt: ts,
			App:         model.AppMeta{Name: "payments-web", Environment: "prod", Team: "payments"},
			Host:        model.HostInfo{Hostname: "pay-web-01", MachineID: "m-pay-web-01", OS: "linux", Platform: "kubernetes"},
			Processes: []model.ProcessInfo{
				{PID: 10, Name: "node", AppName: "payments-web", ServedDir: "/app/payments-web", Runtime: "nodejs", RuntimeVersion: "20.11.0", Exposure: "internet", ListeningPorts: []uint32{3000}},
			},
			SBOM: model.CycloneDXBOM{
				BOMFormat:   "CycloneDX",
				SpecVersion: "1.6",
				Components: []model.CycloneDXComponent{
					{Type: "library", Name: "axios", Version: "1.5.1", PURL: axiosPURL, Properties: axiosProps},
					{
						Type: "library", Name: "lodash", Version: "4.17.20", PURL: lodashPURL,
						Properties: []model.CycloneDXProperty{
							{Name: "karon:ecosystem", Value: "npm"},
							{Name: "karon:source_dir", Value: "/app/payments-web"},
							{Name: "karon:app", Value: "payments-web"},
						},
					},
				},
			},
		}
	}

	if _, err := st.IngestSnapshot(ctx, paymentsSnap(now.Add(-2*time.Minute), true)); err != nil {
		t.Fatalf("ingest payments-web: %v", err)
	}

	// Team B: same axios@1.5.1 on disk ONLY (not statically imported).
	if _, err := st.IngestSnapshot(ctx, &model.Snapshot{
		AgentID:     "agent-analytics-batch",
		CollectedAt: now.Add(-2 * time.Minute),
		App:         model.AppMeta{Name: "analytics-batch", Environment: "prod", Team: "analytics"},
		Host:        model.HostInfo{Hostname: "analytics-01", MachineID: "m-analytics-01", OS: "linux", Platform: "vm"},
		Processes: []model.ProcessInfo{
			{PID: 20, Name: "node", AppName: "analytics-batch", ServedDir: "/app/analytics-batch", Runtime: "nodejs", RuntimeVersion: "20.11.0", Exposure: "loopback"},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat:   "CycloneDX",
			SpecVersion: "1.6",
			Components: []model.CycloneDXComponent{
				{
					Type: "library", Name: "axios", Version: "1.5.1", PURL: axiosPURL,
					Properties: []model.CycloneDXProperty{
						{Name: "karon:ecosystem", Value: "npm"},
						{Name: "karon:source_dir", Value: "/app/analytics-batch"},
						{Name: "karon:app", Value: "analytics-batch"},
					},
				},
			},
		},
	}); err != nil {
		t.Fatalf("ingest analytics-batch: %v", err)
	}

	// Separate tenant with identical host_id to verify tenant isolation.
	otherTenantCtx := WithTenant(ctx, "tenant-other")
	if _, err := st.IngestSnapshot(otherTenantCtx, &model.Snapshot{
		AgentID:     "agent-other-tenant",
		CollectedAt: now.Add(-1 * time.Minute),
		App:         model.AppMeta{Name: "analytics-batch", Environment: "prod", Team: "analytics"},
		Host:        model.HostInfo{Hostname: "analytics-01", MachineID: "m-analytics-01", OS: "linux", Platform: "vm"},
		Processes:   []model.ProcessInfo{{PID: 30, Name: "node", ServedDir: "/app/analytics-batch", Runtime: "nodejs", RuntimeVersion: "20.11.0"}},
		SBOM: model.CycloneDXBOM{
			BOMFormat:   "CycloneDX",
			SpecVersion: "1.6",
			Components: []model.CycloneDXComponent{
				{
					Type: "library", Name: "axios", Version: "1.5.1", PURL: axiosPURL,
					Properties: []model.CycloneDXProperty{
						{Name: "karon:ecosystem", Value: "npm"},
						{Name: "karon:source_dir", Value: "/app/analytics-batch"},
						{Name: "karon:statically_imported", Value: "true"},
					},
				},
			},
		},
	}); err != nil {
		t.Fatalf("ingest other tenant: %v", err)
	}

	// Attach CVEs for axios and lodash.
	for _, vr := range []model.VulnerabilityRecord{
		{
			ID: "CVE-2023-45857", Severity: "MEDIUM", CVSSScore: 6.5, Summary: "Axios CSRF token exposure",
			PURL: axiosPURL, Ecosystem: "npm", PackageName: "axios", InstalledVersion: "1.5.1", FixedVersion: "1.6.0",
		},
		{
			ID: "CVE-2021-23337", Severity: "HIGH", CVSSScore: 7.2, Summary: "Lodash command injection",
			PURL: lodashPURL, Ecosystem: "npm", PackageName: "lodash", InstalledVersion: "4.17.20", FixedVersion: "4.17.21",
		},
	} {
		if err := st.UpsertVulnerability(ctx, vr); err != nil {
			t.Fatalf("UpsertVulnerability %s: %v", vr.ID, err)
		}
	}

	// 1. Verify ListComponents and JSON omitempty behavior.
	comps, err := st.ListComponents(ctx, "", "", "")
	if err != nil {
		t.Fatalf("ListComponents: %v", err)
	}
	var sawPayAxios, sawPayLodash, sawAnaAxios bool
	for _, c := range comps {
		raw, _ := json.Marshal(c)
		switch {
		case c.AppName == "payments-web" && c.Name == "axios":
			sawPayAxios = true
			if !c.StaticallyImported || !strings.Contains(string(raw), `"statically_imported":true`) {
				t.Errorf("expected payments-web axios statically_imported=true, got %s", string(raw))
			}
		case c.AppName == "payments-web" && c.Name == "lodash":
			sawPayLodash = true
			if c.StaticallyImported || strings.Contains(string(raw), "statically_imported") {
				t.Errorf("expected payments-web lodash to omit statically_imported, got %s", string(raw))
			}
		case c.AppName == "analytics-batch" && c.Name == "axios":
			sawAnaAxios = true
			if c.StaticallyImported || strings.Contains(string(raw), "statically_imported") {
				t.Errorf("expected analytics-batch axios to omit statically_imported (must not leak from payments or tenant-other), got %s", string(raw))
			}
		}
	}
	if !sawPayAxios || !sawPayLodash || !sawAnaAxios {
		t.Fatalf("missing expected components: payAxios=%v payLodash=%v anaAxios=%v", sawPayAxios, sawPayLodash, sawAnaAxios)
	}

	// 2. Verify ListVulnerabilities projection and JSON omitempty.
	vulns, err := st.ListVulnerabilities(ctx, "", "", "")
	if err != nil {
		t.Fatalf("ListVulnerabilities: %v", err)
	}
	vulnByID := map[string]VulnerabilitySummary{}
	for _, v := range vulns {
		vulnByID[v.ID] = v
	}
	axiosVuln, ok := vulnByID["CVE-2023-45857"]
	if !ok || !axiosVuln.StaticallyImported || axiosVuln.ConfirmedLoaded {
		t.Fatalf("expected CVE-2023-45857 StaticallyImported=true ConfirmedLoaded=false, got %+v", axiosVuln)
	}
	for _, br := range axiosVuln.BlastRadius {
		if br.AppName == "payments-web" && !br.StaticallyImported {
			t.Errorf("expected payments-web blast target StaticallyImported=true")
		}
		if br.AppName == "analytics-batch" && br.StaticallyImported {
			t.Errorf("expected analytics-batch blast target StaticallyImported=false")
		}
	}
	lodashVuln, ok := vulnByID["CVE-2021-23337"]
	if !ok || lodashVuln.StaticallyImported {
		t.Fatalf("expected CVE-2021-23337 StaticallyImported=false, got %+v", lodashVuln)
	}
	if raw, _ := json.Marshal(lodashVuln); strings.Contains(string(raw), "statically_imported") {
		t.Errorf("expected non-imported vuln JSON to omit statically_imported, got %s", string(raw))
	}

	// 3. Verify GetAppDetail projection for both apps.
	payDetail, err := st.GetAppDetail(ctx, "payments-web::prod")
	if err != nil {
		t.Fatalf("GetAppDetail payments-web: %v", err)
	}
	var payDetailAxiosComp, payDetailAxiosVuln bool
	for _, c := range payDetail.Components {
		if c.Name == "axios" && c.StaticallyImported {
			payDetailAxiosComp = true
		}
	}
	for _, v := range payDetail.Vulnerabilities {
		if v.ID == "CVE-2023-45857" && v.StaticallyImported {
			payDetailAxiosVuln = true
		}
	}
	if !payDetailAxiosComp || !payDetailAxiosVuln {
		t.Fatalf("GetAppDetail missing static import flags: comp=%v vuln=%v", payDetailAxiosComp, payDetailAxiosVuln)
	}

	anaDetail, err := st.GetAppDetail(ctx, "analytics-batch::prod")
	if err != nil {
		t.Fatalf("GetAppDetail analytics-batch: %v", err)
	}
	for _, v := range anaDetail.Vulnerabilities {
		if v.StaticallyImported {
			t.Fatalf("analytics-batch GetAppDetail leaked StaticallyImported=true: %+v", v)
		}
	}

	// 4. Verify RBAC FilterVulnerabilitiesForAccess recomputes StaticallyImported without cross-team leakage.
	analyticsVulns := FilterVulnerabilitiesForAccess(vulns, AccessContext{Role: "developer", AllowedTeams: []string{"analytics"}})
	if len(analyticsVulns) != 1 || analyticsVulns[0].ID != "CVE-2023-45857" {
		t.Fatalf("expected 1 vuln for analytics team, got %+v", analyticsVulns)
	}
	if analyticsVulns[0].StaticallyImported {
		t.Fatalf("FilterVulnerabilitiesForAccess leaked StaticallyImported=true from payments team to analytics team")
	}
	paymentsVulns := FilterVulnerabilitiesForAccess(vulns, AccessContext{Role: "developer", AllowedTeams: []string{"payments"}})
	foundPayScoped := false
	for _, pv := range paymentsVulns {
		if pv.ID == "CVE-2023-45857" {
			foundPayScoped = pv.StaticallyImported
		}
	}
	if !foundPayScoped {
		t.Fatalf("expected payments RBAC scope to retain StaticallyImported=true on CVE-2023-45857")
	}

	// 5. Verify SHA-256 deduplicated repeat snapshot preserves StaticallyImported=true.
	if _, err := st.IngestSnapshot(ctx, paymentsSnap(now.Add(-1*time.Minute), true)); err != nil {
		t.Fatalf("re-ingest dedup payments-web: %v", err)
	}
	vulnsAfterDedup, err := st.ListVulnerabilities(ctx, "", "CVE-2023-45857", "payments-web::prod")
	if err != nil || len(vulnsAfterDedup) != 1 || !vulnsAfterDedup[0].StaticallyImported {
		t.Fatalf("expected SHA-256 dedup snapshot to preserve StaticallyImported=true, got %+v (err=%v)", vulnsAfterDedup, err)
	}

	// 6. Verify latest snapshot clearing karon:statically_imported removes the flag (no stale snapshot leak).
	if _, err := st.IngestSnapshot(ctx, paymentsSnap(now, false)); err != nil {
		t.Fatalf("ingest cleared payments-web: %v", err)
	}
	compsCleared, err := st.ListComponents(ctx, "axios", "", "payments-web::prod")
	if err != nil || len(compsCleared) != 1 || compsCleared[0].StaticallyImported {
		t.Fatalf("expected latest snapshot without statically_imported to clear flag on component, got %+v (err=%v)", compsCleared, err)
	}
	vulnsCleared, err := st.ListVulnerabilities(ctx, "", "CVE-2023-45857", "payments-web::prod")
	if err != nil || len(vulnsCleared) != 1 || vulnsCleared[0].StaticallyImported {
		t.Fatalf("expected latest snapshot without statically_imported to clear flag on vuln, got %+v (err=%v)", vulnsCleared, err)
	}
}

func TestV230AIVRAMServingNowProjectionAndLatestSnapshot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := OpenStore(filepath.Join(t.TempDir(), "v230-ai-vram.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer st.Close()

	now := time.Now().UTC()
	buildAISnap := func(ts time.Time, llamaServing bool) *model.Snapshot {
		llamaProps := []model.CycloneDXProperty{
			{Name: "karon:ecosystem", Value: "ml-bom"},
			{Name: "karon:source_dir", Value: "/var/lib/ollama/models"},
			{Name: "karon:scanner", Value: "karon-ai-vram-probe"},
		}
		if llamaServing {
			llamaProps = append(llamaProps,
				model.CycloneDXProperty{Name: "karon:loaded_in_memory", Value: "true"},
				model.CycloneDXProperty{Name: "karon:serving_now", Value: "true"},
				model.CycloneDXProperty{Name: "karon:vram_bytes", Value: "6442450944"},
			)
		}
		return &model.Snapshot{
			AgentID:     "agent-gpu-01",
			CollectedAt: ts,
			App:         model.AppMeta{Name: "llm-node", Environment: "prod", Team: "ai-platform"},
			Host:        model.HostInfo{Hostname: "gpu-01", MachineID: "m-gpu-01", OS: "linux", Platform: "bare-metal"},
			Processes: []model.ProcessInfo{
				{
					PID: 500, Name: "ollama", ServedDir: "/var/lib/ollama/models",
					Entrypoint: "llama3.1:8b", Runtime: "ollama", RuntimeVersion: "0.5.4",
					ListeningPorts: []uint32{11434}, Exposure: "loopback",
				},
			},
			SBOM: model.CycloneDXBOM{
				BOMFormat:   "CycloneDX",
				SpecVersion: "1.6",
				Components: []model.CycloneDXComponent{
					{
						BOMRef:     "pkg:generic/ml-model/llama3.1%3A8b",
						Type:       "machine-learning-model",
						Name:       "llama3.1:8b",
						Version:    "Q4_K_M",
						PURL:       "pkg:generic/ml-model/llama3.1%3A8b",
						Properties: llamaProps,
					},
					{
						BOMRef:  "pkg:generic/ml-model/dormant-model.gguf",
						Type:    "machine-learning-model",
						Name:    "dormant-model.gguf",
						Version: "Q4_0",
						PURL:    "pkg:generic/ml-model/dormant-model.gguf",
						Properties: []model.CycloneDXProperty{
							{Name: "karon:ecosystem", Value: "ml-bom"},
							{Name: "karon:source_dir", Value: "/var/lib/ollama/models"},
							{Name: "karon:scanner", Value: "karon-mlbom"},
						},
					},
					// Ordinary library component stamped with karon:serving_now=true must NEVER trigger ML-BOM ServingNow.
					{
						BOMRef:  "pkg:pypi/openai@1.58.1",
						Type:    "library",
						Name:    "openai",
						Version: "1.58.1",
						PURL:    "pkg:pypi/openai@1.58.1",
						Properties: []model.CycloneDXProperty{
							{Name: "karon:ecosystem", Value: "PyPI"},
							{Name: "karon:source_dir", Value: "/var/lib/ollama/models"},
							{Name: "karon:serving_now", Value: "true"},
						},
					},
				},
			},
		}
	}

	if _, err := st.IngestSnapshot(ctx, buildAISnap(now.Add(-2*time.Minute), true)); err != nil {
		t.Fatalf("ingest ai snap: %v", err)
	}

	rep, err := st.GetAIRadar(ctx, AccessContext{})
	if err != nil {
		t.Fatalf("GetAIRadar: %v", err)
	}
	if rep.Summary.ServingNowModels != 1 {
		t.Fatalf("ServingNowModels = %d, want 1", rep.Summary.ServingNowModels)
	}
	var sawLlamaServing, sawDormantNotServing bool
	for _, m := range rep.LocalModels {
		if m.Kind != "ml_bom_model" {
			if m.ServingNow {
				t.Errorf("non ml_bom_model entry should not have ServingNow=true: %+v", m)
			}
			continue
		}
		raw, _ := json.Marshal(m)
		switch m.ModelName {
		case "llama3.1:8b":
			sawLlamaServing = m.ServingNow
			if !strings.Contains(string(raw), `"serving_now":true`) {
				t.Errorf("expected serving_now:true in JSON, got %s", string(raw))
			}
		case "dormant-model.gguf":
			sawDormantNotServing = !m.ServingNow
			if strings.Contains(string(raw), "serving_now") {
				t.Errorf("expected dormant model JSON to omit serving_now, got %s", string(raw))
			}
		}
	}
	if !sawLlamaServing || !sawDormantNotServing {
		t.Fatalf("unexpected model serving states: llama=%v dormant=%v models=%+v", sawLlamaServing, sawDormantNotServing, rep.LocalModels)
	}

	// RBAC scoping to a different team must report 0 ServingNowModels.
	scopedRep, err := st.GetAIRadar(ctx, AccessContext{Role: "developer", AllowedTeams: []string{"other-team"}})
	if err != nil {
		t.Fatalf("GetAIRadar scoped: %v", err)
	}
	if scopedRep.Summary.ServingNowModels != 0 {
		t.Fatalf("expected 0 ServingNowModels for other-team, got %d", scopedRep.Summary.ServingNowModels)
	}

	// SHA-256 deduplicated repeat snapshot must preserve ServingNow=true.
	if _, err := st.IngestSnapshot(ctx, buildAISnap(now.Add(-1*time.Minute), true)); err != nil {
		t.Fatalf("re-ingest dedup ai snap: %v", err)
	}
	repDedup, err := st.GetAIRadar(ctx, AccessContext{})
	if err != nil || repDedup.Summary.ServingNowModels != 1 {
		t.Fatalf("expected dedup snapshot to preserve ServingNowModels=1, got %+v (err=%v)", repDedup.Summary, err)
	}

	// Newer snapshot unloading model from VRAM must clear ServingNow (no stale snapshot leak).
	if _, err := st.IngestSnapshot(ctx, buildAISnap(now, false)); err != nil {
		t.Fatalf("ingest unloaded ai snap: %v", err)
	}
	repUnloaded, err := st.GetAIRadar(ctx, AccessContext{})
	if err != nil {
		t.Fatalf("GetAIRadar unloaded: %v", err)
	}
	if repUnloaded.Summary.ServingNowModels != 0 {
		t.Fatalf("expected ServingNowModels=0 after VRAM unload, got %d", repUnloaded.Summary.ServingNowModels)
	}
	if rawSum, _ := json.Marshal(repUnloaded.Summary); strings.Contains(string(rawSum), "serving_now_models") {
		t.Errorf("expected zero ServingNowModels to be omitted via omitempty, got %s", string(rawSum))
	}
}

func TestV230SeedDemoDataSignals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer st.Close()

	if err := SeedDemoData(ctx, st); err != nil {
		t.Fatalf("SeedDemoData: %v", err)
	}

	// 1. Static import reachability distinct from confirmed loaded in memory.
	vulns, err := st.ListVulnerabilities(ctx, "", "", "")
	if err != nil {
		t.Fatalf("ListVulnerabilities: %v", err)
	}
	var sawStaticOnly, sawLoadedOnly, sawBoth bool
	for _, v := range vulns {
		if v.StaticallyImported && !v.ConfirmedLoaded {
			sawStaticOnly = true
		}
		if v.ConfirmedLoaded && !v.StaticallyImported {
			sawLoadedOnly = true
		}
		if v.ConfirmedLoaded && v.StaticallyImported {
			sawBoth = true
		}
	}
	if !sawStaticOnly || !sawLoadedOnly || !sawBoth {
		t.Fatalf("expected demo seed to showcase static-only (%v), loaded-only (%v), and both (%v) CVEs", sawStaticOnly, sawLoadedOnly, sawBoth)
	}

	comps, err := st.ListComponents(ctx, "next", "", "storefront-web::prod")
	if err != nil || len(comps) == 0 || !comps[0].StaticallyImported {
		t.Fatalf("expected storefront-web next component to have StaticallyImported=true, got %+v (err=%v)", comps, err)
	}

	// 2. AI Radar VRAM serving model alongside dormant on-disk model.
	ai, err := st.GetAIRadar(ctx, AccessContext{})
	if err != nil {
		t.Fatalf("GetAIRadar: %v", err)
	}
	if ai.Summary.ServingNowModels < 1 {
		t.Fatalf("expected ServingNowModels >= 1 in demo seed, got %d", ai.Summary.ServingNowModels)
	}
	var sawServingModel, sawDormantModel bool
	for _, m := range ai.LocalModels {
		if m.Kind != "ml_bom_model" {
			continue
		}
		if m.ServingNow {
			sawServingModel = true
		} else {
			sawDormantModel = true
		}
	}
	if !sawServingModel || !sawDormantModel {
		t.Fatalf("expected both serving (%v) and dormant (%v) ML-BOM models in demo seed", sawServingModel, sawDormantModel)
	}

	// 3. CBOM TLS v2.3.0 properties + liboqs PQC FFI library.
	cbom, err := st.GetCBOMReport(ctx, AccessContext{})
	if err != nil {
		t.Fatalf("GetCBOMReport: %v", err)
	}
	if cbom.Summary.HybridPQCCount < 1 {
		t.Errorf("expected HybridPQCCount >= 1, got %d", cbom.Summary.HybridPQCCount)
	}
	if cbom.Summary.UnverifiedChainCount < 1 {
		t.Errorf("expected UnverifiedChainCount >= 1, got %d", cbom.Summary.UnverifiedChainCount)
	}
	if cbom.Summary.LegacyFallbackCount < 1 {
		t.Errorf("expected LegacyFallbackCount >= 1, got %d", cbom.Summary.LegacyFallbackCount)
	}

	var sawHybridPQC, sawVerifiedChain, sawUnverifiedChain, sawLegacyFallback, sawEastWestHop bool
	for _, c := range cbom.Certificates {
		if c.HybridPQC && c.KeyExchangeGroup == "X25519MLKEM768" {
			sawHybridPQC = true
		}
		if c.ChainVerified {
			sawVerifiedChain = true
		}
		if !c.ChainVerified && c.ChainError != "" {
			sawUnverifiedChain = true
		}
		if c.LegacyTLSFallback && c.ClassicalFallbackAllowed {
			sawLegacyFallback = true
		}
		if c.HopScope == "east_west_hop" {
			sawEastWestHop = true
		}
	}
	if !sawHybridPQC || !sawVerifiedChain || !sawUnverifiedChain || !sawLegacyFallback || !sawEastWestHop {
		t.Fatalf("missing demo CBOM TLS signals: hybridPQC=%v verified=%v unverified=%v legacyFallback=%v eastWest=%v",
			sawHybridPQC, sawVerifiedChain, sawUnverifiedChain, sawLegacyFallback, sawEastWestHop)
	}

	sawLibOQS := false
	for _, lib := range cbom.CryptoLibraries {
		if lib.PQCProvider == "liboqs" && lib.PQCFFI && len(lib.PQCAlgorithms) >= 2 {
			sawLibOQS = true
		}
	}
	if !sawLibOQS {
		t.Fatalf("expected liboqs PQC FFI crypto library in demo CBOM report, got %+v", cbom.CryptoLibraries)
	}

	// 4. Posture findings for ipv6-imds-egress, ecs-task-metadata-egress, and linux-sshd-weak-config.
	posture, err := st.GetPostureSummary(ctx, "", "")
	if err != nil {
		t.Fatalf("GetPostureSummary: %v", err)
	}
	seenChecks := map[string]bool{}
	for _, f := range posture.Findings {
		seenChecks[f.CheckID] = true
	}
	for _, want := range []string{"ipv6-imds-egress", "ecs-task-metadata-egress", "linux-sshd-weak-config"} {
		if !seenChecks[want] {
			t.Errorf("expected posture check_id %q in demo seed findings, seen=%+v", want, seenChecks)
		}
	}
}
