package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mapGetenv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestParseServerConfigDefaultsAndEnvOverrides(t *testing.T) {
	// 1. Bare defaults
	cfg, err := parseServerConfig(nil, mapGetenv(nil))
	if err != nil {
		t.Fatalf("parseServerConfig(nil): %v", err)
	}
	if cfg.addr != ":8080" || cfg.dbPath != "karon.db" || !cfg.enableGrype || cfg.seedDemo {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.podTTL != 2*time.Hour || cfg.hostTTL != 72*time.Hour || cfg.snapshotRetention != 168*time.Hour {
		t.Fatalf("unexpected default TTLs: pod=%s host=%s snap=%s", cfg.podTTL, cfg.hostTTL, cfg.snapshotRetention)
	}

	// 2. Environment variable overrides & legacy Google OIDC fallback
	env := map[string]string{
		"PORT":                        "9090",
		"KARON_DB":                    "/tmp/custom.db",
		"KARON_SEED_DEMO":             "true",
		"KARON_ENABLE_GRYPE":          "false",
		"KARON_GOOGLE_CLIENT_ID":      "g-cid",
		"KARON_GOOGLE_CLIENT_SECRET":  "g-sec",
		"KARON_GOOGLE_ALLOWED_DOMAINS": "acme.io, globex.io ",
		"KARON_CVE_SYNC_INTERVAL":     "12h",
		"KARON_ALERT_COOLDOWN":        "30m",
	}
	cfg2, err := parseServerConfig(nil, mapGetenv(env))
	if err != nil {
		t.Fatalf("parseServerConfig(env): %v", err)
	}
	if cfg2.addr != ":9090" || cfg2.dbPath != "/tmp/custom.db" || !cfg2.seedDemo || cfg2.enableGrype {
		t.Fatalf("env overrides not applied: %+v", cfg2)
	}
	if cfg2.podTTL != 0 || cfg2.hostTTL != 0 {
		t.Fatalf("expected KARON_SEED_DEMO=true to default TTLs to 0, got pod=%s host=%s", cfg2.podTTL, cfg2.hostTTL)
	}
	if cfg2.oidcClientID != "g-cid" || cfg2.oidcClientSecret != "g-sec" {
		t.Fatalf("Google OIDC env fallback failed: id=%q sec=%q", cfg2.oidcClientID, cfg2.oidcClientSecret)
	}
	if cfg2.cveSyncInterval != 12*time.Hour || cfg2.alertCooldown != 30*time.Minute {
		t.Fatalf("duration env overrides failed: cve=%s alert=%s", cfg2.cveSyncInterval, cfg2.alertCooldown)
	}
	doms := parseAllowedDomains(cfg2.oidcAllowedDom)
	if len(doms) != 2 || doms[0] != "acme.io" || doms[1] != "globex.io" {
		t.Fatalf("parseAllowedDomains unexpected: %v", doms)
	}

	// 3. CLI --seed-demo disables TTLs unless explicitly set via CLI flag
	cfg3, err := parseServerConfig([]string{"--seed-demo"}, mapGetenv(nil))
	if err != nil {
		t.Fatalf("parseServerConfig(--seed-demo): %v", err)
	}
	if cfg3.podTTL != 0 || cfg3.hostTTL != 0 {
		t.Fatalf("expected CLI --seed-demo to zero default TTLs, got pod=%s host=%s", cfg3.podTTL, cfg3.hostTTL)
	}
	cfg4, err := parseServerConfig([]string{"--seed-demo", "--pod-ttl=15m", "--host-ttl=24h"}, mapGetenv(nil))
	if err != nil {
		t.Fatalf("parseServerConfig(--seed-demo + explicit TTL): %v", err)
	}
	if cfg4.podTTL != 15*time.Minute || cfg4.hostTTL != 24*time.Hour {
		t.Fatalf("explicit CLI TTL flags overridden: pod=%s host=%s", cfg4.podTTL, cfg4.hostTTL)
	}

	// 4. Invalid flag returns error cleanly
	if _, err := parseServerConfig([]string{"--nonexistent-flag"}, mapGetenv(nil)); err == nil {
		t.Fatal("expected error for unknown flag")
	}
}

func TestBuildLLMConfigAndFormatListenURL(t *testing.T) {
	if c := buildLLMConfig(mapGetenv(map[string]string{"GEMINI_API_KEY": "gem-1"})); c.Provider != "gemini" || c.APIKey != "gem-1" {
		t.Fatalf("unexpected gemini fallback: %+v", c)
	}
	if c := buildLLMConfig(mapGetenv(map[string]string{"OPENAI_API_KEY": "oai-1"})); c.Provider != "openai" || c.APIKey != "oai-1" {
		t.Fatalf("unexpected openai fallback: %+v", c)
	}
	if c := buildLLMConfig(mapGetenv(map[string]string{
		"KARON_LLM_API_KEY":  "k-key",
		"KARON_LLM_PROVIDER": "anthropic",
		"KARON_LLM_MODEL":    "claude-sonnet",
	})); c.Provider != "anthropic" || c.APIKey != "k-key" || c.Model != "claude-sonnet" {
		t.Fatalf("unexpected explicit LLM config: %+v", c)
	}
	if got := formatListenURL(":8080", false); got != "http://localhost:8080" {
		t.Fatalf("formatListenURL(:8080, false) = %q", got)
	}
	if got := formatListenURL("0.0.0.0:8443", true); got != "https://0.0.0.0:8443" {
		t.Fatalf("formatListenURL(0.0.0.0:8443, true) = %q", got)
	}
}

func TestValidateServerConfigFailFastSecurityChecks(t *testing.T) {
	badYAML := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(badYAML, []byte("{{not: [valid yaml"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		cfg  serverConfig
	}{
		{"partial OIDC client id only", serverConfig{oidcClientID: "cid"}},
		{"partial OIDC issuer only", serverConfig{oidcIssuer: "https://accounts.google.com"}},
		{"missing rbac file", serverConfig{rbacFile: filepath.Join(t.TempDir(), "missing-rbac.yaml")}},
		{"invalid rbac yaml", serverConfig{rbacFile: badYAML}},
		{"missing policy file", serverConfig{policyFile: filepath.Join(t.TempDir(), "missing-policy.yaml")}},
		{"invalid policy yaml", serverConfig{policyFile: badYAML}},
		{"missing compliance file", serverConfig{complianceFile: filepath.Join(t.TempDir(), "missing-compliance.yaml")}},
		{"invalid compliance yaml", serverConfig{complianceFile: badYAML}},
		{"partial TLS cert only", serverConfig{tlsCert: "/tmp/c.pem"}},
		{"partial TLS key only", serverConfig{tlsKey: "/tmp/k.pem"}},
		{"client CA without TLS", serverConfig{tlsClientCA: "/tmp/ca.pem"}},
	}
	for _, tc := range cases {
		if err := validateServerConfig(&tc.cfg); err == nil {
			t.Fatalf("%s: expected validation error, got nil", tc.name)
		}
	}

	// --mtls-require-agent without full mTLS fails in buildServerRuntime
	_, err := buildServerRuntime(&serverConfig{dbPath: ":memory:", mtlsRequireAgent: true}, mapGetenv(nil))
	if err == nil || !strings.Contains(err.Error(), "mtls-require-agent") {
		t.Fatalf("expected mtls-require-agent failure, got %v", err)
	}
}

func TestBuildServerRuntimeAndCLIModes(t *testing.T) {
	// 1. --version mode
	var verOut bytes.Buffer
	if err := runCLI(context.Background(), []string{"--version"}, mapGetenv(nil), strings.NewReader(""), &verOut); err != nil {
		t.Fatalf("runCLI(--version): %v", err)
	}
	if !strings.HasPrefix(verOut.String(), "karon-server v") {
		t.Fatalf("unexpected --version output: %q", verOut.String())
	}

	// 2. buildServerRuntime with :memory:, enrollment CA auto-creation, webhook, OTLP, postgres RLS no-op
	tmp := t.TempDir()
	cfg, err := parseServerConfig([]string{
		"--db=:memory:",
		"--enable-grype=false",
		"--webhook-url=https://hooks.example.test/karon",
		"--otlp-endpoint=http://127.0.0.1:4318/v1/metrics",
		"--enroll-ca-cert=" + filepath.Join(tmp, "ca.crt"),
		"--enroll-ca-key=" + filepath.Join(tmp, "ca.key"),
		"--enable-postgres-rls",
	}, mapGetenv(nil))
	if err != nil {
		t.Fatalf("parseServerConfig: %v", err)
	}
	rt, err := buildServerRuntime(cfg, mapGetenv(nil))
	if err != nil {
		t.Fatalf("buildServerRuntime: %v", err)
	}
	defer rt.Close()

	rec := httptest.NewRecorder()
	rt.srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz returned %d: %s", rec.Code, rec.Body.String())
	}
	var health map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if health["status"] != "ok" || health["otlp_enabled"] != true {
		t.Fatalf("unexpected health response: %+v", health)
	}

	// 3. --backup mode writes consistent SQLite backup file
	srcDB := filepath.Join(tmp, "src.db")
	bakDB := filepath.Join(tmp, "backup.db")
	if err := runCLI(context.Background(), []string{"--db=" + srcDB, "--backup=" + bakDB}, mapGetenv(nil), strings.NewReader(""), &bytes.Buffer{}); err != nil {
		t.Fatalf("runCLI(--backup): %v", err)
	}
	if info, err := os.Stat(bakDB); err != nil || info.Size() == 0 {
		t.Fatalf("expected non-empty backup DB at %s, err=%v", bakDB, err)
	}

	// 4. --mcp-stdio mode responds to JSON-RPC initialize over stdin/stdout
	mcpIn := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n")
	var mcpOut bytes.Buffer
	if err := runCLI(context.Background(), []string{"--db=:memory:", "--enable-grype=false", "--mcp-stdio"}, mapGetenv(nil), mcpIn, &mcpOut); err != nil {
		t.Fatalf("runCLI(--mcp-stdio): %v", err)
	}
	if !strings.Contains(mcpOut.String(), `"serverInfo"`) {
		t.Fatalf("unexpected MCP stdio response: %s", mcpOut.String())
	}

	// 5. --compliance-file / KARON_COMPLIANCE_FILE wires custom YAML compliance packs cleanly
	compFile := filepath.Join(tmp, "custom-compliance.yaml")
	if err := os.WriteFile(compFile, []byte(`frameworks:
  - id: cli-test-pack
    title: CLI Test Compliance Pack
    controls:
      - id: CLI-01
        article: Sec. 1
        title: Zero KEVs
        metric_check: kev_zero
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgComp, err := parseServerConfig([]string{"--db=:memory:", "--enable-grype=false"}, mapGetenv(map[string]string{"KARON_COMPLIANCE_FILE": compFile}))
	if err != nil {
		t.Fatalf("parseServerConfig(KARON_COMPLIANCE_FILE): %v", err)
	}
	if cfgComp.complianceFile != compFile {
		t.Fatalf("expected complianceFile=%s, got %q", compFile, cfgComp.complianceFile)
	}
	rtComp, err := buildServerRuntime(cfgComp, mapGetenv(nil))
	if err != nil {
		t.Fatalf("buildServerRuntime(complianceFile): %v", err)
	}
	defer rtComp.Close()
	recFw := httptest.NewRecorder()
	rtComp.srv.ServeHTTP(recFw, httptest.NewRequest(http.MethodGet, "/api/v1/compliance/frameworks", nil))
	if recFw.Code != http.StatusOK || !strings.Contains(recFw.Body.String(), `"cli-test-pack"`) {
		t.Fatalf("expected custom compliance pack cli-test-pack, code=%d body=%s", recFw.Code, recFw.Body.String())
	}

	// 6. --intel-keygen, --export-intel-bundle, --import-intel-bundle --import-intel-only, and --offline mode
	keyDir := filepath.Join(tmp, "intel-keys")
	var keyOut bytes.Buffer
	if err := runCLI(context.Background(), []string{"--intel-keygen=" + keyDir}, mapGetenv(nil), strings.NewReader(""), &keyOut); err != nil {
		t.Fatalf("runCLI(--intel-keygen): %v", err)
	}
	if !strings.Contains(keyOut.String(), "Generated Ed25519 intel bundle keypair") {
		t.Fatalf("unexpected --intel-keygen output: %s", keyOut.String())
	}
	privKey := filepath.Join(keyDir, "karon-intel-signing.key")
	pubKey := filepath.Join(keyDir, "karon-intel-verify.pub")
	bundlePath := filepath.Join(tmp, "karon-intel.json.gz")
	var expOut bytes.Buffer
	if err := runCLI(context.Background(), []string{
		"--db=" + srcDB, "--export-intel-bundle=" + bundlePath, "--intel-signing-key=" + privKey,
	}, mapGetenv(nil), strings.NewReader(""), &expOut); err != nil {
		t.Fatalf("runCLI(--export-intel-bundle): %v", err)
	}
	if !strings.Contains(expOut.String(), "signed=true") {
		t.Fatalf("expected signed=true in export output: %s", expOut.String())
	}

	airgapDB := filepath.Join(tmp, "airgap.db")
	var impOut bytes.Buffer
	if err := runCLI(context.Background(), []string{
		"--db=" + airgapDB, "--offline", "--import-intel-bundle=" + bundlePath,
		"--intel-verify-pubkey=" + pubKey, "--import-intel-only",
	}, mapGetenv(nil), strings.NewReader(""), &impOut); err != nil {
		t.Fatalf("runCLI(--import-intel-bundle): %v", err)
	}
	if !strings.Contains(impOut.String(), "signature_verified=true") {
		t.Fatalf("expected signature_verified=true in import output: %s", impOut.String())
	}
}

func TestParseServerConfig_V220RollupsAndOTelFlags(t *testing.T) {
	// Defaults: rollups enabled, OTel TTL 1h
	cfg, err := parseServerConfig(nil, mapGetenv(nil))
	if err != nil {
		t.Fatalf("parseServerConfig default: %v", err)
	}
	if !cfg.enableMaterializedRollups || cfg.otelMetricsTTL != time.Hour {
		t.Fatalf("unexpected defaults: rollups=%v ttl=%s", cfg.enableMaterializedRollups, cfg.otelMetricsTTL)
	}

	// Env overrides
	cfgEnv, err := parseServerConfig(nil, mapGetenv(map[string]string{
		"KARON_ENABLE_MATERIALIZED_ROLLUPS": "false",
		"KARON_OTEL_METRICS_TTL":            "30m",
	}))
	if err != nil {
		t.Fatalf("parseServerConfig env: %v", err)
	}
	if cfgEnv.enableMaterializedRollups || cfgEnv.otelMetricsTTL != 30*time.Minute {
		t.Fatalf("unexpected env overrides: rollups=%v ttl=%s", cfgEnv.enableMaterializedRollups, cfgEnv.otelMetricsTTL)
	}

	// CLI flag overrides env
	cfgCLI, err := parseServerConfig([]string{
		"--enable-materialized-rollups=true",
		"--otel-metrics-ttl=2h",
	}, mapGetenv(map[string]string{
		"KARON_ENABLE_MATERIALIZED_ROLLUPS": "false",
		"KARON_OTEL_METRICS_TTL":            "30m",
	}))
	if err != nil {
		t.Fatalf("parseServerConfig cli: %v", err)
	}
	if !cfgCLI.enableMaterializedRollups || cfgCLI.otelMetricsTTL != 2*time.Hour {
		t.Fatalf("unexpected cli overrides: rollups=%v ttl=%s", cfgCLI.enableMaterializedRollups, cfgCLI.otelMetricsTTL)
	}
}

func TestBuildIntegrationConfigs_LinearEnv(t *testing.T) {
	integ := buildIntegrationConfigs(mapGetenv(map[string]string{
		"KARON_LINEAR_API_KEY":  "lin_api_abc123",
		"KARON_LINEAR_TEAM_KEY": "SEC",
		"KARON_LINEAR_TEAM_ID":  "team-uuid-1",
		"KARON_LINEAR_ENDPOINT": "https://api.linear.app/graphql",
	}))
	if !integ.linear.Enabled() || integ.linear.APIKey != "lin_api_abc123" || integ.linear.TeamKey != "SEC" || integ.linear.TeamID != "team-uuid-1" || integ.linear.Endpoint != "https://api.linear.app/graphql" {
		t.Fatalf("unexpected linear integration config: %+v", integ.linear)
	}
}
