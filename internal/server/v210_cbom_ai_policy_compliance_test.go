package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func boolPtr(b bool) *bool { return &b }

// TestV210_SchemaMigrationAndPostgresDialectParity verifies:
// 1. Pre-existing v12 SQLite DBs without the 5 new tls_certs columns migrate idempotently on OpenStore.
// 2. PostgreSQL 16 DDL (`schemaStatements(dialectPostgres)`) includes all 5 CBOM columns + tenant_id RLS.
// 3. rebindSQL converts INSERT/SELECT statements for tls_certs cleanly for PostgreSQL.
func TestV210_SchemaMigrationAndPostgresDialectParity(t *testing.T) {
	t.Parallel()
	dbFile := filepath.Join(t.TempDir(), "legacy-v12.db")

	// Simulate an older v12 database where tls_certs lacks the 5 new CBOM columns.
	rawDB, err := sql.Open("sqlite", dbFile)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	_, err = rawDB.Exec(`
		CREATE TABLE apps (
			tenant_id TEXT NOT NULL DEFAULT 'default',
			id TEXT NOT NULL,
			name TEXT NOT NULL,
			environment TEXT NOT NULL,
			team TEXT NOT NULL DEFAULT '',
			owner TEXT NOT NULL DEFAULT '',
			business_unit TEXT NOT NULL DEFAULT '',
			criticality TEXT NOT NULL DEFAULT 'tier-2',
			tags_json TEXT NOT NULL DEFAULT '{}',
			last_seen_at TEXT NOT NULL,
			PRIMARY KEY (tenant_id, id)
		);
		CREATE TABLE hosts (
			tenant_id TEXT NOT NULL DEFAULT 'default',
			id TEXT NOT NULL,
			hostname TEXT NOT NULL,
			os TEXT NOT NULL DEFAULT '',
			os_name TEXT NOT NULL DEFAULT '',
			os_version TEXT NOT NULL DEFAULT '',
			os_distro TEXT NOT NULL DEFAULT '',
			kernel_version TEXT NOT NULL DEFAULT '',
			arch TEXT NOT NULL DEFAULT '',
			platform TEXT NOT NULL DEFAULT '',
			container_id TEXT NOT NULL DEFAULT '',
			k8s_namespace TEXT NOT NULL DEFAULT '',
			k8s_pod TEXT NOT NULL DEFAULT '',
			k8s_node TEXT NOT NULL DEFAULT '',
			ip_addresses_json TEXT NOT NULL DEFAULT '[]',
			cpus INTEGER NOT NULL DEFAULT 0,
			memory_mb INTEGER NOT NULL DEFAULT 0,
			last_seen_at TEXT NOT NULL,
			PRIMARY KEY (tenant_id, id)
		);
		CREATE TABLE tls_certs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			tenant_id TEXT NOT NULL DEFAULT 'default',
			app_id TEXT NOT NULL,
			host_id TEXT NOT NULL,
			port INTEGER NOT NULL DEFAULT 0,
			source TEXT NOT NULL DEFAULT '',
			subject_cn TEXT NOT NULL DEFAULT '',
			issuer TEXT NOT NULL DEFAULT '',
			not_before TEXT NOT NULL DEFAULT '',
			not_after TEXT NOT NULL DEFAULT '',
			days_until_expiry INTEGER NOT NULL DEFAULT 0,
			is_expired INTEGER NOT NULL DEFAULT 0,
			is_self_signed INTEGER NOT NULL DEFAULT 0,
			signature_algo TEXT NOT NULL DEFAULT '',
			weak_algo INTEGER NOT NULL DEFAULT 0,
			status TEXT NOT NULL DEFAULT 'valid',
			process_name TEXT NOT NULL DEFAULT '',
			served_dir TEXT NOT NULL DEFAULT '',
			last_seen_at TEXT NOT NULL
		);
		INSERT INTO apps (tenant_id, id, name, environment, team, last_seen_at)
			VALUES ('default', 'legacy-app::prod', 'legacy-app', 'prod', 'payments', '2026-01-01T00:00:00Z');
		INSERT INTO hosts (tenant_id, id, hostname, last_seen_at)
			VALUES ('default', 'host-legacy', 'legacy-01', '2026-01-01T00:00:00Z');
		INSERT INTO tls_certs (tenant_id, app_id, host_id, port, source, subject_cn, issuer, signature_algo, weak_algo, status, last_seen_at)
			VALUES ('default', 'legacy-app::prod', 'host-legacy', 443, 'pem-file', 'legacy.example.com', 'Corp CA', 'SHA1-RSA', 1, 'valid', '2026-01-01T00:00:00Z');
	`)
	if err != nil {
		t.Fatalf("seed legacy v12 sqlite: %v", err)
	}
	_ = rawDB.Close()

	// Re-open via OpenStore — must migrate cleanly and preserve existing rows with derived quantum_status.
	store, err := OpenStore(dbFile)
	if err != nil {
		t.Fatalf("OpenStore upgrade failed: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	if ver := store.SchemaVersion(ctx); ver != CurrentSchemaVersion {
		t.Fatalf("expected schema version %d, got %d", CurrentSchemaVersion, ver)
	}
	certs, err := store.ListTLSCerts(ctx, "")
	if err != nil || len(certs) != 1 {
		t.Fatalf("ListTLSCerts after migration failed: len=%d err=%v", len(certs), err)
	}
	if certs[0].QuantumStatus != "weak_classic" || certs[0].Team != "payments" {
		t.Fatalf("expected migrated legacy SHA1-RSA row to classify as weak_classic with team=payments, got %+v", certs[0])
	}

	// Verify PostgreSQL 16 DDL and RLS parity
	pgDDL := strings.Join(schemaStatements(dialectPostgres), "\n")
	for _, col := range []string{"public_key_algo", "key_size_bits", "tls_version", "cipher_suite", "quantum_status"} {
		if !strings.Contains(pgDDL, col) {
			t.Fatalf("PostgreSQL DDL missing column %q", col)
		}
	}
	rlsDDL := strings.Join(GeneratePostgresRLSDDL(), "\n")
	if !strings.Contains(rlsDDL, "ALTER TABLE tls_certs ENABLE ROW LEVEL SECURITY") ||
		!strings.Contains(rlsDDL, "FORCE ROW LEVEL SECURITY") {
		t.Fatalf("PostgreSQL RLS DDL missing tls_certs policy")
	}
	rebound := rebindSQL(dialectPostgres, `SELECT public_key_algo, quantum_status FROM tls_certs WHERE tenant_id = ? AND app_id = ?`)
	if !strings.Contains(rebound, "$1") || !strings.Contains(rebound, "$2") || strings.Contains(rebound, "?") {
		t.Fatalf("rebindSQL failed for postgres: %q", rebound)
	}
}

// TestV210_CBOMAndCycloneDX16Export verifies CBOM persistence, PQC scoring, priority ranking,
// CycloneDX 1.6 default SBOM + CBOM export, and legacy ?spec=1.5 fallback.
func TestV210_CBOMAndCycloneDX16Export(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()

	// App 1: Tier-1 internet-exposed app with weak RSA-1024 + TLS 1.0 cert, RSA-2048 cert, and EOL OpenSSL 1.0.2
	_, err = store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-pay", CollectedAt: now,
		App:  model.AppMeta{Name: "payments-gateway", Environment: "prod", Team: "payments", Owner: "pay@acme.io", BusinessUnit: "Banking", Criticality: "tier-1", Tags: map[string]string{"internet-facing": "true"}},
		Host: model.HostInfo{Hostname: "pay-gw-01", MachineID: "m-pay-01", OS: "linux", OSName: "Ubuntu", OSVersion: "22.04", OSDistro: "ubuntu", Platform: "kubernetes"},
		Processes: []model.ProcessInfo{
			{PID: 101, Name: "nginx", Runtime: "nginx", RuntimeVersion: "1.25.3", Exposure: "internet", ListeningPorts: []uint32{443}, ServedDir: "/srv/pay", GitRepo: "https://github.com/acme/pay"},
		},
		TLSCerts: []model.TLSCertInfo{
			{
				Port: 443, Source: "nginx-config", SubjectCN: "legacy.pay.acme.io", Issuer: "OldCA",
				NotBefore: now.AddDate(-1, 0, 0).Format(time.RFC3339), NotAfter: now.AddDate(0, 0, 10).Format(time.RFC3339),
				DaysUntilExpiry: 10, SignatureAlgo: "SHA1-RSA", WeakAlgo: true, Status: "expiring_soon",
				PublicKeyAlgo: "RSA", KeySizeBits: 1024, TLSVersion: "TLS 1.0", CipherSuite: "TLS_RSA_WITH_AES_128_CBC_SHA",
				QuantumStatus: "weak_classic", ServedDir: "/srv/pay",
			},
			{
				Port: 8443, Source: "loopback-tls", SubjectCN: "api.pay.acme.io", Issuer: "LetsEncrypt",
				NotBefore: now.AddDate(0, -1, 0).Format(time.RFC3339), NotAfter: now.AddDate(0, 6, 0).Format(time.RFC3339),
				DaysUntilExpiry: 180, SignatureAlgo: "SHA256-RSA", Status: "valid",
				PublicKeyAlgo: "RSA", KeySizeBits: 2048, TLSVersion: "TLS 1.3", CipherSuite: "TLS_AES_256_GCM_SHA384",
				QuantumStatus: "quantum_vulnerable", ServedDir: "/srv/pay",
			},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.6",
			Components: []model.CycloneDXComponent{
				{
					Type: "library", Name: "openssl", Version: "1.0.2k", PURL: "pkg:rpm/rhel/openssl@1.0.2k",
					Properties: []model.CycloneDXProperty{
						{Name: "karon:ecosystem", Value: "rpm"},
						{Name: "karon:source_dir", Value: "/srv/pay"},
						{Name: "karon:loaded_in_memory", Value: "true"},
					},
				},
				{
					Type: "library", Name: "crypto-js", Version: "4.2.0", PURL: "pkg:npm/crypto-js@4.2.0",
					Properties: []model.CycloneDXProperty{
						{Name: "karon:ecosystem", Value: "npm"},
						{Name: "karon:source_dir", Value: "/srv/pay"},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// App 2: Quantum-safe internal app with ML-DSA cert and OpenSSL 3.5.0
	_, err = store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-pqc", CollectedAt: now,
		App:  model.AppMeta{Name: "pqc-vault", Environment: "prod", Team: "security", Owner: "sec@acme.io", Criticality: "tier-2"},
		Host: model.HostInfo{Hostname: "vault-01", MachineID: "m-vault-01", OS: "linux", OSName: "Ubuntu", OSVersion: "24.04", OSDistro: "ubuntu", Platform: "aws"},
		Processes: []model.ProcessInfo{
			{PID: 202, Name: "vault", Runtime: "go", RuntimeVersion: "1.24.0", Exposure: "loopback", ServedDir: "/srv/vault", GitRepo: "https://github.com/acme/vault"},
		},
		TLSCerts: []model.TLSCertInfo{
			{
				Port: 443, Source: "pem-file", SubjectCN: "vault.internal", Issuer: "PQC-Root",
				NotBefore: now.AddDate(0, -1, 0).Format(time.RFC3339), NotAfter: now.AddDate(1, 0, 0).Format(time.RFC3339),
				DaysUntilExpiry: 365, SignatureAlgo: "ML-DSA-65", Status: "valid",
				PublicKeyAlgo: "ML-DSA-65", KeySizeBits: 768, TLSVersion: "TLS 1.3",
				QuantumStatus: "quantum_safe", ServedDir: "/srv/vault",
			},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.6",
			Components: []model.CycloneDXComponent{
				{
					Type: "library", Name: "openssl", Version: "3.5.0", PURL: "pkg:deb/ubuntu/openssl@3.5.0",
					Properties: []model.CycloneDXProperty{{Name: "karon:source_dir", Value: "/srv/vault"}},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{})

	// 1. GET /api/v1/cbom
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/cbom", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/cbom returned %d: %s", rec.Code, rec.Body.String())
	}
	var cbom CBOMReport
	if err := json.Unmarshal(rec.Body.Bytes(), &cbom); err != nil {
		t.Fatal(err)
	}
	if cbom.SpecVersion != "1.6" {
		t.Fatalf("expected spec_version=1.6, got %q", cbom.SpecVersion)
	}
	// 3 certs + 3 crypto libraries = 6 total crypto assets
	// QuantumSafe: ML-DSA cert + OpenSSL 3.5.0 = 2
	// WeakClassic: RSA-1024 cert + OpenSSL 1.0.2k = 2
	// QuantumVulnerable: RSA-2048 cert + crypto-js 4.2.0 = 2
	if cbom.Summary.TotalCryptoAssets != 6 || cbom.Summary.QuantumSafeCount != 2 || cbom.Summary.WeakClassicCount != 2 || cbom.Summary.QuantumVulnerableCount != 2 {
		t.Fatalf("unexpected CBOM summary: %+v", cbom.Summary)
	}
	if cbom.Summary.WeakTLSCount != 1 || cbom.Summary.ExpiringCertsCount != 1 || cbom.Summary.CryptoLibrariesCount != 3 {
		t.Fatalf("unexpected TLS/library counts in CBOM summary: %+v", cbom.Summary)
	}
	if cbom.Summary.QuantumReadinessScore < 40 || cbom.Summary.QuantumReadinessScore > 60 {
		t.Fatalf("expected balanced QuantumReadinessScore ~50, got %d", cbom.Summary.QuantumReadinessScore)
	}
	if len(cbom.Algorithms) != 3 {
		t.Fatalf("expected 3 algorithm breakdown rows, got %+v", cbom.Algorithms)
	}
	if len(cbom.PriorityMigrations) < 2 {
		t.Fatalf("expected >= 2 priority migrations, got %+v", cbom.PriorityMigrations)
	}
	// Priority 1 MUST be the weak RSA-1024 / TLS 1.0 cert
	if cbom.PriorityMigrations[0].Priority != 1 || cbom.PriorityMigrations[0].QuantumStatus != "weak_classic" || cbom.PriorityMigrations[0].Severity != "CRITICAL" {
		t.Fatalf("expected Priority 1 to be CRITICAL weak_classic cert, got %+v", cbom.PriorityMigrations[0])
	}

	// 2. GET /api/v1/cbom/export
	recExp := httptest.NewRecorder()
	srv.ServeHTTP(recExp, httptest.NewRequest(http.MethodGet, "/api/v1/cbom/export", nil))
	if recExp.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/cbom/export returned %d: %s", recExp.Code, recExp.Body.String())
	}
	if cd := recExp.Header().Get("Content-Disposition"); !strings.Contains(cd, `karon-cbom-1.6.cdx.json`) {
		t.Fatalf("unexpected Content-Disposition: %q", cd)
	}
	var cbomDoc model.CycloneDXBOM
	if err := json.Unmarshal(recExp.Body.Bytes(), &cbomDoc); err != nil {
		t.Fatal(err)
	}
	if cbomDoc.BOMFormat != "CycloneDX" || cbomDoc.SpecVersion != "1.6" || len(cbomDoc.Components) == 0 {
		t.Fatalf("unexpected CBOM export doc: format=%s spec=%s comps=%d", cbomDoc.BOMFormat, cbomDoc.SpecVersion, len(cbomDoc.Components))
	}
	foundCertAsset, foundProtoAsset, foundLibAsset := false, false, false
	for _, c := range cbomDoc.Components {
		if c.Type != "cryptographic-asset" || c.CryptoProperties == nil {
			t.Fatalf("CBOM export contained non-crypto component or nil CryptoProperties: %+v", c)
		}
		switch c.CryptoProperties.AssetType {
		case "certificate":
			foundCertAsset = true
		case "protocol":
			foundProtoAsset = true
		case "related-crypto-material":
			foundLibAsset = true
		}
	}
	if !foundCertAsset || !foundProtoAsset || !foundLibAsset {
		t.Fatalf("missing expected CBOM asset types: cert=%v proto=%v lib=%v", foundCertAsset, foundProtoAsset, foundLibAsset)
	}

	// 3. GET /api/v1/apps/{id}/sbom defaults to 1.6 with cryptographic-assets, and ?spec=1.5 falls back cleanly
	recSBOM16 := httptest.NewRecorder()
	srv.ServeHTTP(recSBOM16, httptest.NewRequest(http.MethodGet, "/api/v1/apps/payments-gateway::prod/sbom", nil))
	if recSBOM16.Code != http.StatusOK {
		t.Fatalf("GET app sbom 1.6 returned %d", recSBOM16.Code)
	}
	var sbom16 model.CycloneDXBOM
	_ = json.Unmarshal(recSBOM16.Body.Bytes(), &sbom16)
	if sbom16.SpecVersion != "1.6" {
		t.Fatalf("expected default SBOM specVersion 1.6, got %q", sbom16.SpecVersion)
	}
	hasCrypto16 := false
	for _, c := range sbom16.Components {
		if c.Type == "cryptographic-asset" && c.CryptoProperties != nil {
			hasCrypto16 = true
			break
		}
	}
	if !hasCrypto16 {
		t.Fatal("expected CycloneDX 1.6 app SBOM to include cryptographic-asset components")
	}

	recSBOM15 := httptest.NewRecorder()
	srv.ServeHTTP(recSBOM15, httptest.NewRequest(http.MethodGet, "/api/v1/apps/payments-gateway::prod/sbom?spec=1.5", nil))
	if recSBOM15.Code != http.StatusOK {
		t.Fatalf("GET app sbom 1.5 returned %d", recSBOM15.Code)
	}
	var sbom15 model.CycloneDXBOM
	_ = json.Unmarshal(recSBOM15.Body.Bytes(), &sbom15)
	if sbom15.SpecVersion != "1.5" {
		t.Fatalf("expected legacy SBOM specVersion 1.5, got %q", sbom15.SpecVersion)
	}
	for _, c := range sbom15.Components {
		if c.Type == "cryptographic-asset" {
			t.Fatalf("legacy 1.5 SBOM should not include CycloneDX 1.6 cryptographic-asset: %+v", c)
		}
	}
}

// TestV210_AIRadarEndToEnd verifies local LLM inference, vector DBs, ML-BOM artifacts (incl. pickle),
// SaaS LLM SDK attribution, MCP servers, external LLM egress, DB-to-AI exfiltration paths, and Overview KPIs.
func TestV210_AIRadarEndToEnd(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()

	// App 1: Customer support agent — connects to Postgres AND api.openai.com, bundles openai + @anthropic-ai/sdk + unsafe .pkl model
	_, err = store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-ai-1", CollectedAt: now,
		App:  model.AppMeta{Name: "support-copilot", Environment: "prod", Team: "ai-platform", Owner: "ai@acme.io", Criticality: "tier-1"},
		Host: model.HostInfo{Hostname: "ai-pod-01", MachineID: "m-ai-01", OS: "linux", OSName: "Ubuntu", OSVersion: "22.04", Platform: "kubernetes"},
		Processes: []model.ProcessInfo{
			{
				PID: 301, Name: "python3", Runtime: "python", RuntimeVersion: "3.11.8", Exposure: "network",
				ListeningPorts: []uint32{8000}, ServedDir: "/app/copilot",
				OutboundConns: []model.OutboundConnection{
					{RemoteIP: "10.0.1.50", RemotePort: 5432, RemoteHost: "customers-pg.internal", Protocol: "postgres"},
					{RemoteIP: "104.18.7.192", RemotePort: 443, RemoteHost: "api.openai.com", Protocol: "https"},
				},
			},
			{
				PID: 302, Name: "ollama", Runtime: "ollama", RuntimeVersion: "0.5.4", Framework: "Ollama LLM",
				Entrypoint: "llama3.2:8b", Exposure: "loopback", User: "ollama", ListeningPorts: []uint32{11434}, ServedDir: "/app/copilot",
			},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.6",
			Components: []model.CycloneDXComponent{
				{Type: "library", Name: "openai", Version: "1.58.1", PURL: "pkg:pypi/openai@1.58.1", Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "pypi"}, {Name: "karon:source_dir", Value: "/app/copilot"}, {Name: "karon:loaded_in_memory", Value: "true"}}},
				{Type: "library", Name: "@anthropic-ai/sdk", Version: "0.32.1", PURL: "pkg:npm/%40anthropic-ai/sdk@0.32.1", Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "npm"}, {Name: "karon:source_dir", Value: "/app/copilot"}}},
				{Type: "machine-learning-model", Name: "fraud-scorer.pkl", Version: "1.0", Properties: []model.CycloneDXProperty{{Name: "karon:source_dir", Value: "/app/copilot"}}},
				{Type: "machine-learning-model", Name: "embeddings.safetensors", Version: "2.0", Properties: []model.CycloneDXProperty{{Name: "karon:source_dir", Value: "/app/copilot"}}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// App 2: Exposed live MCP server running as root + fastmcp SDK + shadow unmapped process
	_, err = store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-mcp-1", CollectedAt: now,
		App:  model.AppMeta{Name: "ops-mcp-gateway", Environment: "prod", Team: "devops", Owner: "ops@acme.io", Criticality: "tier-2"},
		Host: model.HostInfo{Hostname: "mcp-vm-01", MachineID: "m-mcp-01", OS: "linux", OSName: "Ubuntu", OSVersion: "22.04", Platform: "aws"},
		Processes: []model.ProcessInfo{
			{
				PID: 401, Name: "python3", Cmdline: "python3 -m fastmcp run --host 0.0.0.0 --port 8081",
				Runtime: "python", RuntimeVersion: "3.12.1", Framework: "MCP Server", User: "root",
				Exposure: "internet", ListeningPorts: []uint32{8081}, ServedDir: "/srv/mcp",
			},
		},
		SecurityFindings: []model.SecurityFinding{
			{CheckID: "mcp-server-exposed", Severity: "CRITICAL", Title: "MCP server exposed on internet interface", PID: 401, ProcessName: "python3", ServedDir: "/srv/mcp"},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.6",
			Components: []model.CycloneDXComponent{
				{Type: "library", Name: "fastmcp", Version: "0.4.1", PURL: "pkg:pypi/fastmcp@0.4.1", Properties: []model.CycloneDXProperty{{Name: "karon:source_dir", Value: "/srv/mcp"}}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{})
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/ai-radar", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/ai-radar returned %d: %s", rec.Code, rec.Body.String())
	}
	var radar AIRadarReport
	if err := json.Unmarshal(rec.Body.Bytes(), &radar); err != nil {
		t.Fatal(err)
	}

	if radar.Summary.TotalAIApps != 2 || radar.Summary.LocalInferenceServers != 1 || radar.Summary.SaaSLLMSDKApps != 1 {
		t.Fatalf("unexpected AI Radar summary: %+v", radar.Summary)
	}
	if radar.Summary.LiveMCPServers != 1 || radar.Summary.ExposedMCPServers != 1 || radar.Summary.MLBOMModels != 2 || radar.Summary.AIDataFlowRisks != 1 {
		t.Fatalf("unexpected MCP/ML-BOM/DataFlow counts: %+v", radar.Summary)
	}
	if len(radar.SaaSLLMWorkloads) != 1 || radar.SaaSLLMWorkloads[0].PrimaryProvider != "Multi-Provider" || !radar.SaaSLLMWorkloads[0].HasExternalEgress {
		t.Fatalf("unexpected SaaS LLM workload: %+v", radar.SaaSLLMWorkloads)
	}
	if len(radar.ExternalLLMEgress) != 1 || radar.ExternalLLMEgress[0].Provider != "OpenAI" || radar.ExternalLLMEgress[0].TargetHost != "api.openai.com" {
		t.Fatalf("unexpected ExternalLLMEgress: %+v", radar.ExternalLLMEgress)
	}
	if len(radar.AIDataFlowPaths) != 1 || radar.AIDataFlowPaths[0].Severity != "CRITICAL" {
		t.Fatalf("expected CRITICAL DB-to-AI exfiltration path, got %+v", radar.AIDataFlowPaths)
	}
	if len(radar.MCPServers) != 1 || radar.MCPServers[0].HardeningStatus != "CRITICAL" || radar.MCPServers[0].DetectionSource != "both" {
		t.Fatalf("unexpected MCP server entry: %+v", radar.MCPServers)
	}
	foundUnsafePickle := false
	for _, lm := range radar.LocalModels {
		if lm.ModelName == "fraud-scorer.pkl" && lm.UnsafeFormat {
			foundUnsafePickle = true
		}
	}
	if !foundUnsafePickle {
		t.Fatalf("expected fraud-scorer.pkl flagged as UnsafeFormat, got %+v", radar.LocalModels)
	}

	// Overview should carry additive AI/MCP summary fields
	recOv := httptest.NewRecorder()
	srv.ServeHTTP(recOv, httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil))
	var ov OverviewResponse
	_ = json.Unmarshal(recOv.Body.Bytes(), &ov)
	if ov.AIAppsCount != 2 || ov.MCPServersCount != 1 {
		t.Fatalf("expected overview ai_apps_count=2 mcp_servers_count=1, got ai=%d mcp=%d", ov.AIAppsCount, ov.MCPServersCount)
	}

	// Verify agent-emitted "llama-cpp" runtime is classified as a local AI inference server end-to-end
	if !isLocalAIRuntime("llama-cpp") {
		t.Fatal("expected isLocalAIRuntime(\"llama-cpp\") == true")
	}
	_, err = store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-llama-1", CollectedAt: now,
		App:  model.AppMeta{Name: "edge-llama-cpp", Environment: "prod", Team: "ai-platform", Owner: "ai@acme.io", Criticality: "tier-2"},
		Host: model.HostInfo{Hostname: "gpu-edge-01", MachineID: "m-gpu-edge-01", OS: "linux", OSName: "Ubuntu", OSVersion: "24.04", Platform: "bare-metal"},
		Processes: []model.ProcessInfo{
			{
				PID: 350, Name: "llama-server", Runtime: "llama-cpp", RuntimeVersion: "b4120", Framework: "llama.cpp Server",
				Entrypoint: "qwen2.5-7b-instruct.gguf", Exposure: "network", User: "llama", ListeningPorts: []uint32{8080}, ServedDir: "/opt/models",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	radarWithLlama, err := store.GetAIRadar(ctx, AccessContext{Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if radarWithLlama.Summary.LocalInferenceServers != 2 {
		t.Fatalf("expected LocalInferenceServers=2 after ingesting llama-cpp, got %+v", radarWithLlama.Summary)
	}
	foundLlamaCpp := false
	for _, lm := range radarWithLlama.LocalModels {
		if lm.AppName == "edge-llama-cpp" && lm.Runtime == "llama-cpp" && lm.ModelName == "qwen2.5-7b-instruct.gguf" {
			foundLlamaCpp = true
			break
		}
	}
	if !foundLlamaCpp {
		t.Fatalf("expected llama-cpp runtime in AI Radar LocalModels, got %+v", radarWithLlama.LocalModels)
	}
}

// TestV210_DeclarativePoliciesAndSchema verifies custom YAML PolicyMatch predicates,
// the 2 new default rules (no-weak-crypto, no-exposed-mcp-servers), and GET /api/v1/policies/schema.
func TestV210_DeclarativePoliciesAndSchema(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()

	// Seed an app triggering Java < 17, unsigned image, AGPL license, loaded CVSS >= 9.0, weak crypto, AI SDK, and exposed MCP
	_, err = store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-pol", CollectedAt: now,
		App:  model.AppMeta{Name: "legacy-ai-bank", Environment: "prod", Team: "retail-core", Owner: "eng@acme.io", BusinessUnit: "Retail Banking", Criticality: "tier-1", Tags: map[string]string{"internet-facing": "true"}},
		Host: model.HostInfo{Hostname: "bank-01", MachineID: "m-bank-01", OS: "linux", OSName: "RHEL", OSVersion: "8.9", Platform: "kubernetes"},
		Processes: []model.ProcessInfo{
			{
				PID: 501, Name: "java", Runtime: "java", RuntimeVersion: "11.0.22", Exposure: "internet",
				ListeningPorts: []uint32{8443}, ServedDir: "/srv/bank",
				ImageSpec: "ghcr.io/acme/bank@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				ImageSigned: boolPtr(false),
			},
			{
				PID: 502, Name: "mcp-server", Runtime: "mcp-server", Framework: "MCP Server",
				Exposure: "network", ListeningPorts: []uint32{9000}, ServedDir: "/srv/bank",
			},
		},
		TLSCerts: []model.TLSCertInfo{
			{
				Port: 8443, Source: "pem-file", SubjectCN: "bank.acme.io", Issuer: "OldCA",
				DaysUntilExpiry: 20, Status: "warning", SignatureAlgo: "SHA256-RSA",
				PublicKeyAlgo: "RSA", KeySizeBits: 1024, TLSVersion: "TLS 1.1", QuantumStatus: "weak_classic", ServedDir: "/srv/bank",
			},
		},
		SecurityFindings: []model.SecurityFinding{
			{CheckID: "mcp-server-exposed", Severity: "HIGH", Title: "MCP server exposed on network", PID: 502, ProcessName: "mcp-server", ServedDir: "/srv/bank"},
			{CheckID: "weak-crypto-key", Severity: "HIGH", Title: "Weak RSA-1024 cert", ServedDir: "/srv/bank"},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.6",
			Components: []model.CycloneDXComponent{
				{
					Type: "library", Name: "log4j-core", Version: "2.14.1", PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
					Licenses:   model.MakeLicenseChoices("AGPL-3.0"),
					Properties: []model.CycloneDXProperty{{Name: "karon:source_dir", Value: "/srv/bank"}, {Name: "karon:loaded_in_memory", Value: "true"}},
				},
				{
					Type: "library", Name: "openai", Version: "1.50.0", PURL: "pkg:pypi/openai@1.50.0",
					Properties: []model.CycloneDXProperty{{Name: "karon:source_dir", Value: "/srv/bank"}},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID: "CVE-2021-44228", Severity: "CRITICAL", CVSSScore: 10.0, Summary: "Log4Shell",
		Ecosystem: "Maven", PackageName: "log4j-core", InstalledVersion: "2.14.1",
		PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", Source: "osv.dev", IsKEV: true,
	}); err != nil {
		t.Fatal(err)
	}

	// Clean compliant app that should NOT match any custom predicate rule
	_, err = store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-clean", CollectedAt: now,
		App:  model.AppMeta{Name: "modern-ledger", Environment: "prod", Team: "retail-core", Owner: "eng@acme.io", BusinessUnit: "Retail Banking", Criticality: "tier-1"},
		Host: model.HostInfo{Hostname: "ledger-01", MachineID: "m-ledger-01", OS: "linux", OSName: "Ubuntu", OSVersion: "24.04", Platform: "kubernetes"},
		Processes: []model.ProcessInfo{
			{
				PID: 601, Name: "java", Runtime: "java", RuntimeVersion: "21.0.5", Exposure: "loopback",
				ServedDir: "/srv/ledger", GitRepo: "https://github.com/acme/ledger",
				ImageSpec:   "ghcr.io/acme/ledger@sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
				ImageSigned: boolPtr(true),
			},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.6",
			Components: []model.CycloneDXComponent{
				{Type: "library", Name: "slf4j-api", Version: "2.0.16", PURL: "pkg:maven/org.slf4j/slf4j-api@2.0.16", Licenses: model.MakeLicenseChoices("MIT"), Properties: []model.CycloneDXProperty{{Name: "karon:source_dir", Value: "/srv/ledger"}}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Default rules must include no-weak-crypto and no-exposed-mcp-servers and fire on legacy-ai-bank
	defRep, err := store.EvaluatePolicies(ctx, DefaultPolicyRules(), "defaults", "", "high")
	if err != nil {
		t.Fatal(err)
	}
	if defRep.TotalRules != 10 {
		t.Fatalf("expected 10 default rules, got %d", defRep.TotalRules)
	}
	foundWeakRule, foundMCPRule := false, false
	for _, r := range defRep.Results {
		if r.Rule.ID == "no-weak-crypto" && r.Status == "FAIL" && r.ViolationCount >= 1 {
			foundWeakRule = true
		}
		if r.Rule.ID == "no-exposed-mcp-servers" && r.Status == "FAIL" && r.ViolationCount >= 1 {
			foundMCPRule = true
		}
	}
	if !foundWeakRule || !foundMCPRule {
		t.Fatalf("expected no-weak-crypto (%v) and no-exposed-mcp-servers (%v) to FAIL", foundWeakRule, foundMCPRule)
	}

	// 2. Custom YAML declarative policy rules testing ALL composable predicates
	policyPath := filepath.Join(t.TempDir(), "v210-policies.yaml")
	yamlContent := `rules:
  - id: java-lt-17
    name: Java < 17 in prod
    severity: high
    enabled: true
    type: custom_predicate
    match:
      environment: prod
      business_unit: Retail Banking
      runtime: java
      runtime_version_lt: "17"
  - id: loaded-log4j-agpl-cvss9
    name: Loaded Log4j AGPL CVSS>=9 Internet
    severity: critical
    enabled: true
    type: custom_predicate
    match:
      criticality: tier-1
      platform: kubernetes
      component_match: "log4j*"
      license_in: ["AGPL-3.0"]
      exposure_in: ["internet"]
      min_cvss: 9.0
      require_loaded: true
  - id: tls-and-crypto-and-posture
    name: Weak Crypto + Expiring TLS + Posture
    severity: high
    enabled: true
    type: custom_predicate
    match:
      max_tls_days: 30
      weak_crypto: true
      quantum_vulnerable: true
      posture_check_in: ["weak-crypto-key"]
  - id: ai-mcp-unsigned
    name: AI SDK + MCP + Unsigned Image
    severity: critical
    enabled: true
    type: custom_predicate
    match:
      ai_sdk_detected: true
      mcp_server_detected: true
      require_signed_image: true
  - id: no-match-impossible-and
    name: Impossible AND combination
    severity: high
    enabled: true
    type: custom_predicate
    match:
      environment: staging
      runtime: java
      runtime_version_lt: "17"
`
	if err := os.WriteFile(policyPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{PolicyFile: policyPath})

	recEval := httptest.NewRecorder()
	srv.ServeHTTP(recEval, httptest.NewRequest(http.MethodGet, "/api/v1/policies/evaluate", nil))
	if recEval.Code != http.StatusOK {
		t.Fatalf("GET policies/evaluate returned %d: %s", recEval.Code, recEval.Body.String())
	}
	var rep PolicyEvaluationReport
	if err := json.Unmarshal(recEval.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.TotalRules != 5 || rep.FailedRules != 4 || rep.PassedRules != 1 {
		t.Fatalf("expected 4 failed and 1 passed custom predicate rules, got total=%d failed=%d passed=%d results=%+v",
			rep.TotalRules, rep.FailedRules, rep.PassedRules, rep.Results)
	}
	for _, r := range rep.Results {
		if r.Rule.ID == "no-match-impossible-and" {
			if r.Status != "PASS" {
				t.Fatalf("expected impossible AND rule to PASS, got %+v", r)
			}
			continue
		}
		if r.ViolationCount != 1 || r.Violations[0].AppName != "legacy-ai-bank" {
			t.Fatalf("expected rule %s to match only legacy-ai-bank, got %+v", r.Rule.ID, r.Violations)
		}
	}

	// 3. GET /api/v1/policies/schema
	recSchema := httptest.NewRecorder()
	srv.ServeHTTP(recSchema, httptest.NewRequest(http.MethodGet, "/api/v1/policies/schema", nil))
	if recSchema.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/policies/schema returned %d", recSchema.Code)
	}
	var schema PolicySchemaResponse
	if err := json.Unmarshal(recSchema.Body.Bytes(), &schema); err != nil {
		t.Fatal(err)
	}
	if len(schema.Predicates) < 15 || !strings.Contains(schema.StarterYAML, "custom_predicate") {
		t.Fatalf("unexpected policy schema response: predicates=%d", len(schema.Predicates))
	}
}

// TestV210_ComplianceFrameworksAndCustomYAML verifies soc2, fca-pra, eu-ai-act built-in packs,
// custom --compliance-file YAML packs, GET /api/v1/compliance/frameworks, tamper-evident digests,
// and fail-fast invalid YAML validation.
func TestV210_ComplianceFrameworksAndCustomYAML(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()

	// Seed an app with AI data flow + unsafe pickle + exposed MCP + weak crypto
	_, err = store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-comp", CollectedAt: now,
		App:  model.AppMeta{Name: "ai-advisor", Environment: "prod", Team: "wealth", Owner: "wealth@acme.io", Criticality: "tier-1"},
		Host: model.HostInfo{Hostname: "wealth-01", MachineID: "m-wealth-01", OS: "linux", OSName: "Ubuntu", OSVersion: "22.04", Platform: "kubernetes"},
		Processes: []model.ProcessInfo{
			{
				PID: 701, Name: "python3", Runtime: "python", RuntimeVersion: "3.10.12", Framework: "MCP Server",
				Exposure: "internet", ListeningPorts: []uint32{8080}, ServedDir: "/srv/wealth",
				OutboundConns: []model.OutboundConnection{
					{RemoteIP: "10.0.2.10", RemotePort: 5432, RemoteHost: "wealth-db.internal", Protocol: "postgres"},
					{RemoteIP: "104.18.1.1", RemotePort: 443, RemoteHost: "api.anthropic.com", Protocol: "https"},
				},
			},
		},
		TLSCerts: []model.TLSCertInfo{
			{Port: 443, Source: "pem-file", SubjectCN: "wealth.acme.io", DaysUntilExpiry: 90, Status: "valid", PublicKeyAlgo: "RSA", KeySizeBits: 1024, TLSVersion: "TLS 1.0", QuantumStatus: "weak_classic", ServedDir: "/srv/wealth"},
		},
		SecurityFindings: []model.SecurityFinding{
			{CheckID: "mcp-server-exposed", Severity: "CRITICAL", Title: "Exposed MCP server", PID: 701, ProcessName: "python3", ServedDir: "/srv/wealth"},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.6",
			Components: []model.CycloneDXComponent{
				{Type: "library", Name: "anthropic", Version: "0.42.0", PURL: "pkg:pypi/anthropic@0.42.0", Properties: []model.CycloneDXProperty{{Name: "karon:source_dir", Value: "/srv/wealth"}}},
				{Type: "machine-learning-model", Name: "risk-weights.pkl", Version: "1.0", Properties: []model.CycloneDXProperty{{Name: "karon:source_dir", Value: "/srv/wealth"}}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Custom YAML compliance pack
	tmpDir := t.TempDir()
	compFile := filepath.Join(tmpDir, "acme-compliance.yaml")
	customPackYAML := `frameworks:
  - id: acme-finserv
    title: Acme Financial Services Security Standard
    description: Custom bank control pack for Python >= 3.11 and zero weak crypto.
    controls:
      - id: ACME-PY
        article: Sec. 1.1
        title: Production Python Must Be >= 3.11
        fail_threshold: 1
        match:
          environment: prod
          runtime: python
          runtime_version_lt: "3.11"
      - id: ACME-CRYPTO
        article: Sec. 2.1
        title: Zero Weak Cryptography
        metric_check: weak_crypto_zero
`
	if err := os.WriteFile(compFile, []byte(customPackYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Fail-fast invalid YAML validation tests
	badFile := filepath.Join(tmpDir, "bad-compliance.yaml")
	_ = os.WriteFile(badFile, []byte("frameworks: [invalid"), 0o600)
	if _, err := LoadCompliancePacksStrict(badFile); err == nil {
		t.Fatal("expected error for malformed compliance YAML")
	}
	badMetricFile := filepath.Join(tmpDir, "bad-metric.yaml")
	_ = os.WriteFile(badMetricFile, []byte("frameworks:\n  - id: bad\n    title: Bad\n    controls:\n      - id: C1\n        title: T1\n        metric_check: nonexistent_metric\n"), 0o600)
	if _, err := LoadCompliancePacksStrict(badMetricFile); err == nil {
		t.Fatal("expected error for unknown metric_check")
	}

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{ComplianceFile: compFile})

	// 1. GET /api/v1/compliance/frameworks lists 7 builtin + 1 custom = 8 frameworks
	recFws := httptest.NewRecorder()
	srv.ServeHTTP(recFws, httptest.NewRequest(http.MethodGet, "/api/v1/compliance/frameworks", nil))
	if recFws.Code != http.StatusOK {
		t.Fatalf("GET compliance/frameworks returned %d", recFws.Code)
	}
	var fwResp ComplianceFrameworksResponse
	if err := json.Unmarshal(recFws.Body.Bytes(), &fwResp); err != nil {
		t.Fatal(err)
	}
	if len(fwResp.Frameworks) != 8 || !strings.Contains(fwResp.StarterYAML, "frameworks:") {
		t.Fatalf("expected 8 compliance frameworks (7 builtin + 1 custom), got %d", len(fwResp.Frameworks))
	}

	// Template YAML download mode
	recTpl := httptest.NewRecorder()
	srv.ServeHTTP(recTpl, httptest.NewRequest(http.MethodGet, "/api/v1/compliance/frameworks?template=1&format=yaml", nil))
	if recTpl.Code != http.StatusOK || !strings.Contains(recTpl.Body.String(), "metric_check: kev_zero") {
		t.Fatalf("expected starter compliance YAML download, code=%d", recTpl.Code)
	}

	// 2. Evaluate soc2, fca-pra, eu-ai-act, and custom acme-finserv + verify SHA-256 digest on each
	for _, tc := range []struct {
		fw           string
		wantControls int
		wantSource   string
		mustFailCtrl string
	}{
		{"soc2", 5, "builtin", "SOC2-CC6.6"},
		{"fca-pra", 5, "builtin", "FCA-CRYPTO-TLS"},
		{"eu-ai-act", 5, "builtin", "AIA-DATA-FLOW"},
		{"acme-finserv", 2, "custom", "ACME-PY"},
	} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/compliance?framework="+tc.fw, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET compliance?framework=%s returned %d: %s", tc.fw, rec.Code, rec.Body.String())
		}
		var rep ComplianceReport
		if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		if rep.Framework != tc.fw || rep.TotalControls != tc.wantControls || rep.Source != tc.wantSource {
			t.Fatalf("framework %s mismatch: got fw=%s total=%d source=%s", tc.fw, rep.Framework, rep.TotalControls, rep.Source)
		}
		// Verify tamper-evident SHA-256 digest
		canonical, _ := json.Marshal(struct {
			Framework   string              `json:"framework"`
			GeneratedAt string              `json:"generated_at"`
			Score       int                 `json:"score"`
			Controls    []ComplianceControl `json:"controls"`
		}{rep.Framework, rep.GeneratedAt, rep.ScorePercent, rep.Controls})
		sum := sha256.Sum256(canonical)
		if rep.SHA256Digest != hex.EncodeToString(sum[:]) {
			t.Fatalf("SHA256Digest mismatch for %s", tc.fw)
		}
		foundFail := false
		for _, c := range rep.Controls {
			if c.ID == tc.mustFailCtrl && c.Status == "FAIL" {
				foundFail = true
			}
		}
		if !foundFail {
			t.Fatalf("expected control %s to FAIL for framework %s; controls=%+v", tc.mustFailCtrl, tc.fw, rep.Controls)
		}
	}
}

// TestV210_RBACAndTenantIsolation verifies strict RBAC team isolation AND multi-tenant isolation
// across all new v2.1.0 endpoints: /api/v1/cbom, /api/v1/cbom/export, /api/v1/ai-radar,
// /api/v1/policies/evaluate, /api/v1/compliance, and /api/v1/apps/{id}/sbom.
func TestV210_RBACAndTenantIsolation(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now().UTC()
	ingestTeamApp := func(tenantID, appName, team, certCN string) {
		t.Helper()
		ctx := WithTenant(context.Background(), tenantID)
		_, err := store.IngestSnapshot(ctx, &model.Snapshot{
			SchemaVersion: "1.0", AgentID: "ag-" + tenantID + "-" + appName, CollectedAt: now,
			App:  model.AppMeta{Name: appName, Environment: "prod", Team: team, Owner: team + "@acme.io", Criticality: "tier-1"},
			Host: model.HostInfo{Hostname: appName + "-host", MachineID: "m-" + tenantID + "-" + appName, OS: "linux", Platform: "kubernetes"},
			Processes: []model.ProcessInfo{
				{PID: 10, Name: "python3", Runtime: "python", RuntimeVersion: "3.10.0", Framework: "MCP Server", Exposure: "internet", ListeningPorts: []uint32{8080}, ServedDir: "/app"},
			},
			TLSCerts: []model.TLSCertInfo{
				{Port: 443, Source: "pem-file", SubjectCN: certCN, DaysUntilExpiry: 5, Status: "expiring_soon", PublicKeyAlgo: "RSA", KeySizeBits: 1024, TLSVersion: "TLS 1.0", QuantumStatus: "weak_classic", ServedDir: "/app"},
			},
			SBOM: model.CycloneDXBOM{
				BOMFormat: "CycloneDX", SpecVersion: "1.6",
				Components: []model.CycloneDXComponent{
					{Type: "library", Name: "openai", Version: "1.50.0", PURL: "pkg:pypi/openai@1.50.0", Properties: []model.CycloneDXProperty{{Name: "karon:source_dir", Value: "/app"}}},
					{Type: "library", Name: "openssl", Version: "1.0.2k", PURL: "pkg:rpm/openssl@1.0.2k", Properties: []model.CycloneDXProperty{{Name: "karon:source_dir", Value: "/app"}}},
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	ingestTeamApp("tenant-a", "alpha-ai", "team-alpha", "alpha.secret.internal")
	ingestTeamApp("tenant-a", "beta-ai", "team-beta", "beta.secret.internal")
	ingestTeamApp("tenant-b", "gamma-ai", "team-alpha", "gamma.other-tenant.internal")

	// Multi-tenant + RBAC server authenticating caller into tenant-a, team-alpha only
	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		ReadAuthenticator: func(r *http.Request) (string, *SessionUser, *AccessContext, bool, string) {
			tid := r.Header.Get("X-Test-Tenant")
			team := r.Header.Get("X-Test-Team")
			acc := &AccessContext{Role: "team_member", AllowedTeams: []string{team}, RBACEnabled: true}
			return tid, &SessionUser{Email: "user@test.io"}, acc, true, ""
		},
	})

	doReq := func(path, tenant, team string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Test-Tenant", tenant)
		req.Header.Set("X-Test-Team", team)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	for _, path := range []string{
		"/api/v1/cbom",
		"/api/v1/cbom/export",
		"/api/v1/ai-radar",
		"/api/v1/policies/evaluate",
		"/api/v1/compliance?framework=eu-ai-act",
		"/api/v1/compliance?framework=soc2",
		"/api/v1/compliance?framework=fca-pra",
	} {
		rec := doReq(path, "tenant-a", "team-alpha")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s returned %d: %s", path, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if strings.Contains(body, "beta-ai") || strings.Contains(body, "beta.secret.internal") {
			t.Fatalf("RBAC leak on %s: team-alpha saw team-beta data: %s", path, body)
		}
		if strings.Contains(body, "gamma-ai") || strings.Contains(body, "gamma.other-tenant.internal") {
			t.Fatalf("tenant leak on %s: tenant-a saw tenant-b data: %s", path, body)
		}
	}

	// Cross-team SBOM download must return 403 Forbidden
	recForbidden := doReq("/api/v1/apps/beta-ai::prod/sbom", "tenant-a", "team-alpha")
	if recForbidden.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on cross-team SBOM export, got %d", recForbidden.Code)
	}
}
