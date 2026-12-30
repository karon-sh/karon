package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"math/big"
	mrand "math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/agent"
	"github.com/karon-sh/karon/internal/model"
)

func TestConfigureRuntimePinsSingleCore(t *testing.T) {
	prev := runtime.GOMAXPROCS(0)
	defer runtime.GOMAXPROCS(prev)

	if got := configureRuntime(); got != 1 {
		t.Fatalf("configureRuntime() = %d, want 1", got)
	}
	if cur := runtime.GOMAXPROCS(0); cur != 1 {
		t.Fatalf("runtime.GOMAXPROCS(0) = %d, want 1", cur)
	}
}

func TestParseCLIFlagsDefaultsAndEnvFallback(t *testing.T) {
	env := map[string]string{
		"KARON_ZOSMF_USER":       "zosuser",
		"KARON_ZOSMF_PASSWORD":   "zospass",
		"KARON_VCENTER_USER":     "vcuser",
		"KARON_VCENTER_PASSWORD": "vcpass",
		"KARON_SCAN_IMAGE":       "dir:/tmp/app",
		"KARON_ENROLL_TOKEN":     "tok-from-env",
		"KARON_ENROLL_DIR":       "/tmp/pki",
	}
	getenv := func(k string) string { return env[k] }

	var stderr bytes.Buffer
	opts, err := parseCLIFlags([]string{
		"--server", "https://karon.example:8443/",
		"--app", "payments-api",
		"--env", "prod",
		"--team", "core-fin",
		"--interval", "2m",
		"--once",
		"--dry-run",
		"--net-conntrack",
		"--probe-ai-vram",
		"--probe-tls-fallback",
	}, getenv, &stderr)
	if err != nil {
		t.Fatalf("parseCLIFlags error: %v", err)
	}
	if opts.ServerURL != "https://karon.example:8443/" || opts.AppName != "payments-api" || opts.EnvName != "prod" || opts.TeamName != "core-fin" {
		t.Fatalf("unexpected core flags: %+v", opts)
	}
	if opts.Interval != 2*time.Minute || !opts.Once || !opts.DryRun || !opts.NetConntrack || !opts.ProbeAIVRAM || !opts.ProbeTLSFallback {
		t.Fatalf("unexpected bool/duration flags: %+v", opts)
	}
	if opts.ZOSMFUser != "zosuser" || opts.ZOSMFPassword != "zospass" || opts.VCenterUser != "vcuser" || opts.VCenterPassword != "vcpass" {
		t.Fatalf("env fallbacks not populated: %+v", opts)
	}
	if opts.ScanImage != "dir:/tmp/app" || opts.EnrollToken != "tok-from-env" || opts.EnrollDir != "/tmp/pki" {
		t.Fatalf("scan/enroll env fallbacks not populated: %+v", opts)
	}
	if opts.GCPRegion != "-" || opts.PolicyFailOn != "high" {
		t.Fatalf("unexpected defaults: gcpRegion=%q policyFailOn=%q", opts.GCPRegion, opts.PolicyFailOn)
	}

	// Unknown flag returns parse error without exiting process
	if _, err := parseCLIFlags([]string{"--does-not-exist"}, getenv, &stderr); err == nil {
		t.Fatal("expected error for unknown flag")
	}
	// --help returns flag.ErrHelp
	if _, err := parseCLIFlags([]string{"--help"}, getenv, &stderr); err != flag.ErrHelp {
		t.Fatalf("expected flag.ErrHelp, got %v", err)
	}
}

func TestApplyCLIOverridesAndTargetMetadataPropagation(t *testing.T) {
	cfg := agent.DefaultConfig()
	cfg.ServerURL = "http://yaml-server:8080"
	cfg.App = model.AppMeta{Name: "yaml-app", Environment: "staging", Team: "yaml-team"}
	cfg.Interval = 60 * time.Second
	cfg.ZOSMFTargets = []agent.ZOSMFTarget{{Name: "z1", URL: "https://z1", App: cfg.App}}
	cfg.VCenterTargets = []agent.VCenterTarget{{Name: "vc1", URL: "https://vc1", App: cfg.App}}
	cfg.AWSLambdaTargets = []agent.AWSLambdaTarget{{Region: "us-east-1", App: cfg.App}}
	cfg.GCPServerlessTargets = []agent.GCPServerlessTarget{{Project: "p1", Region: "-", App: cfg.App}}
	cfg.AzureFunctionsTargets = []agent.AzureFunctionsTarget{{SubscriptionID: "sub1", App: cfg.App}}
	cfg.CloudPaaSTargets = []agent.CloudPaaSTarget{{Provider: "aws", Region: "us-east-1", App: cfg.App}}

	opts := &cliOptions{
		ServerURL:       " https://cli.karon.internal/// ",
		AppName:         "cli-app",
		EnvName:         "prod",
		TeamName:        "cli-team",
		Interval:        45 * time.Second,
		ZOSMFURL:        "https://z2",
		ZOSMFUser:       "u2",
		ZOSMFPassword:   "p2",
		ZOSMFInsecure:   true,
		ZOSMFOnly:       true,
		VCenterURL:      "https://vc2",
		VCenterUser:     "vcu",
		VCenterPassword: "vcp",
		VCenterInsecure: true,
		VCenterOnly:     true,
		AWSRegion:       "eu-west-2",
		AWSLambdaOnly:   true,
		GCPProject:      "gcp-proj",
		GCPRegion:       "europe-west2",
		GCPOnly:         true,
		AzureSub:        "sub-cli",
		AzureOnly:       true,
		AWSPaaSRegion:   "eu-central-1",
		GCPPaaSProject:  "gcp-paas-proj",
		AzurePaaSSub:    "azure-paas-sub",
		CloudPaaSOnly:   true,
		NetConntrack:    true,
		ProbeAIVRAM:     true,
	}

	applyCLIOverrides(cfg, opts)

	if cfg.ServerURL != "https://cli.karon.internal" {
		t.Fatalf("ServerURL = %q, want trimmed URL", cfg.ServerURL)
	}
	if cfg.Interval != 45*time.Second || !cfg.Scan.NetConntrack || !cfg.Scan.ProbeAIVRAM {
		t.Fatalf("Interval/NetConntrack/ProbeAIVRAM not applied: %v / %v / %v", cfg.Interval, cfg.Scan.NetConntrack, cfg.Scan.ProbeAIVRAM)
	}
	wantMeta := model.AppMeta{Name: "cli-app", Environment: "prod", Team: "cli-team"}
	checkMeta := func(label string, got model.AppMeta) {
		t.Helper()
		if got.Name != wantMeta.Name || got.Environment != wantMeta.Environment || got.Team != wantMeta.Team {
			t.Fatalf("%s meta = %+v, want %+v", label, got, wantMeta)
		}
	}
	checkMeta("top-level", cfg.App)
	if len(cfg.ZOSMFTargets) != 2 {
		t.Fatalf("expected 2 zosmf targets, got %d", len(cfg.ZOSMFTargets))
	}
	checkMeta("existing zosmf", cfg.ZOSMFTargets[0].App)
	checkMeta("cli zosmf", cfg.ZOSMFTargets[1].App)
	if len(cfg.VCenterTargets) != 2 {
		t.Fatalf("expected 2 vcenter targets, got %d", len(cfg.VCenterTargets))
	}
	checkMeta("existing vcenter", cfg.VCenterTargets[0].App)
	checkMeta("cli vcenter", cfg.VCenterTargets[1].App)
	if len(cfg.AWSLambdaTargets) != 2 {
		t.Fatalf("expected 2 aws lambda targets, got %d", len(cfg.AWSLambdaTargets))
	}
	checkMeta("existing aws", cfg.AWSLambdaTargets[0].App)
	checkMeta("cli aws", cfg.AWSLambdaTargets[1].App)
	if len(cfg.GCPServerlessTargets) != 2 {
		t.Fatalf("expected 2 gcp targets, got %d", len(cfg.GCPServerlessTargets))
	}
	checkMeta("existing gcp", cfg.GCPServerlessTargets[0].App)
	if len(cfg.AzureFunctionsTargets) != 2 {
		t.Fatalf("expected 2 azure targets, got %d", len(cfg.AzureFunctionsTargets))
	}
	checkMeta("existing azure", cfg.AzureFunctionsTargets[0].App)
	if len(cfg.CloudPaaSTargets) != 4 {
		t.Fatalf("expected 4 cloud paas targets, got %d", len(cfg.CloudPaaSTargets))
	}
	checkMeta("existing paas", cfg.CloudPaaSTargets[0].App)
	if cfg.CloudPaaSTargets[2].Provider != "gcp" || cfg.CloudPaaSTargets[2].Region != "europe-west2" {
		t.Fatalf("unexpected gcp paas target: %+v", cfg.CloudPaaSTargets[2])
	}
	if !cfg.ZOSMFOnly || !cfg.VCenterOnly || !cfg.AWSLambdaOnly || !cfg.GCPOnly || !cfg.AzureOnly || !cfg.CloudPaaSOnly {
		t.Fatal("expected all *-only flags enabled")
	}
}

func TestApplyEnrollResultPrecedenceAndResolveEnrollDir(t *testing.T) {
	if got := resolveEnrollDir("  "); got != defaultEnrollDir {
		t.Fatalf("resolveEnrollDir(blank) = %q, want %q", got, defaultEnrollDir)
	}
	if got := resolveEnrollDir(" /custom/pki "); got != "/custom/pki" {
		t.Fatalf("resolveEnrollDir(custom) = %q", got)
	}

	cfg := agent.DefaultConfig()
	res := &agent.EnrollResult{
		ClientCertPath: "/pki/client.crt",
		ClientKeyPath:  "/pki/client.key",
		CACertPath:     "/pki/ca.crt",
		AppName:        "enrolled-app",
		Environment:    "prod",
		Team:           "secops",
	}
	// Explicit CLI --app must win over enrolled AppName; empty CLI --env/--team inherit enrolled values
	opts := &cliOptions{AppName: "cli-override-app"}
	cfg.App.Name = "cli-override-app"

	applyEnrollResult(cfg, res, opts)
	if cfg.TLS.ClientCert != "/pki/client.crt" || cfg.TLS.ClientKey != "/pki/client.key" || cfg.TLS.CACert != "/pki/ca.crt" {
		t.Fatalf("TLS paths not wired: %+v", cfg.TLS)
	}
	if cfg.App.Name != "cli-override-app" {
		t.Fatalf("CLI --app was overwritten by enroll result: got %q", cfg.App.Name)
	}
	if cfg.App.Environment != "prod" || cfg.App.Team != "secops" {
		t.Fatalf("enrolled env/team not applied: %+v", cfg.App)
	}
}

func TestShouldCrawlLocalHost(t *testing.T) {
	cfg := agent.DefaultConfig()
	if !shouldCrawlLocalHost(cfg) {
		t.Fatal("default config should crawl local host")
	}
	for _, tc := range []struct {
		name string
		set  func(*agent.Config)
	}{
		{"zosmf", func(c *agent.Config) { c.ZOSMFOnly = true }},
		{"vcenter", func(c *agent.Config) { c.VCenterOnly = true }},
		{"aws", func(c *agent.Config) { c.AWSLambdaOnly = true }},
		{"gcp", func(c *agent.Config) { c.GCPOnly = true }},
		{"azure", func(c *agent.Config) { c.AzureOnly = true }},
		{"paas", func(c *agent.Config) { c.CloudPaaSOnly = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := agent.DefaultConfig()
			tc.set(c)
			if shouldCrawlLocalHost(c) {
				t.Fatalf("expected shouldCrawlLocalHost=false when %s-only is true", tc.name)
			}
		})
	}
}

type stubSubmitter struct {
	err   error
	calls int
}

func (s *stubSubmitter) Submit(_ context.Context, _ *model.Snapshot) error {
	s.calls++
	return s.err
}

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSubmitOrPrintSnapshot(t *testing.T) {
	snap := &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "karon-test-agent",
		App:           model.AppMeta{Name: "demo", Environment: "dev"},
	}

	// 1. Dry-run prints valid JSON to stdout without hitting network
	var stdout bytes.Buffer
	if err := submitOrPrintSnapshot(context.Background(), nil, "", true, &stdout, snap); err != nil {
		t.Fatalf("dry-run submitOrPrintSnapshot error: %v", err)
	}
	var decoded model.Snapshot
	if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil {
		t.Fatalf("dry-run output not valid JSON: %v", err)
	}
	if decoded.AgentID != snap.AgentID {
		t.Fatalf("decoded AgentID = %q, want %q", decoded.AgentID, snap.AgentID)
	}

	// 2. Non-dry-run submits successfully
	okSub := &stubSubmitter{}
	if err := submitOrPrintSnapshot(context.Background(), okSub, "https://karon.test", false, &stdout, snap); err != nil {
		t.Fatalf("submit error: %v", err)
	}
	if okSub.calls != 1 {
		t.Fatalf("expected 1 submitted snapshot, got %d", okSub.calls)
	}

	// 3. Non-dry-run propagates submit error
	failSub := &stubSubmitter{err: errors.New("upstream 503")}
	if err := submitOrPrintSnapshot(context.Background(), failSub, "https://karon.test", false, &stdout, snap); err == nil {
		t.Fatal("expected error from failing submitter")
	}
}

func TestRunDaemonLoopOnceDryRunAndCancel(t *testing.T) {
	// --once executes exactly 1 scan and exits
	var count int
	runDaemonLoop(context.Background(), time.Minute, true, false, nil, func() { count++ })
	if count != 1 {
		t.Fatalf("--once ran %d scans, want 1", count)
	}

	// --dry-run executes exactly 1 scan and exits
	count = 0
	runDaemonLoop(context.Background(), time.Minute, false, true, nil, func() { count++ })
	if count != 1 {
		t.Fatalf("--dry-run ran %d scans, want 1", count)
	}

	// Periodic daemon mode runs initial scan and exits cleanly when ctx is cancelled
	ctx, cancel := context.WithCancel(context.Background())
	var stderr bytes.Buffer
	var runs atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		runDaemonLoop(ctx, time.Hour, false, false, &stderr, func() {
			runs.Add(1)
			cancel()
		})
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("runDaemonLoop did not shut down cleanly on context cancel")
	}
	if runs.Load() != 1 {
		t.Fatalf("expected 1 scan before cancel, got %d", runs.Load())
	}
	if !strings.Contains(stderr.String(), "GOMAXPROCS=1") {
		t.Fatalf("expected GOMAXPROCS=1 daemon banner, got %q", stderr.String())
	}
}

func TestJitterDurationBounds(t *testing.T) {
	rng := mrand.New(mrand.NewSource(42))
	if got := jitterDuration(0, rng); got != 60*time.Second {
		t.Fatalf("jitterDuration(0) = %v, want 60s", got)
	}
	if got := jitterDuration(-5*time.Second, rng); got != 60*time.Second {
		t.Fatalf("jitterDuration(-5s) = %v, want 60s", got)
	}
	if got := jitterDuration(500*time.Millisecond, rng); got != time.Second {
		t.Fatalf("jitterDuration(500ms) = %v, want floor 1s", got)
	}

	base := 100 * time.Second
	minBound := 85 * time.Second
	maxBound := 115 * time.Second
	for i := 0; i < 200; i++ {
		d := jitterDuration(base, rng)
		if d < minBound || d > maxBound {
			t.Fatalf("jitterDuration(%v) = %v outside [%v, %v]", base, d, minBound, maxBound)
		}
	}
}

func TestRunEndToEndWiring(t *testing.T) {
	prev := runtime.GOMAXPROCS(0)
	defer runtime.GOMAXPROCS(prev)
	prevLL := applyLandlockFn
	applyLandlockFn = func(cfg *agent.Config, opts agent.LandlockOptions) (agent.LandlockResult, error) {
		plan, err := agent.BuildLandlockPlan(cfg, opts)
		if err != nil {
			return agent.LandlockResult{}, err
		}
		return agent.LandlockResult{Mode: plan.Mode, Skipped: true}, nil
	}
	defer func() { applyLandlockFn = prevLL }()

	// 1. --version prints normalized version and exits 0
	var out, errBuf bytes.Buffer
	if code := run([]string{"--version"}, func(string) string { return "" }, &out, &errBuf); code != 0 {
		t.Fatalf("--version exit code = %d, want 0 (stderr=%s)", code, errBuf.String())
	}
	if !strings.HasPrefix(out.String(), "karon-agent v") {
		t.Fatalf("unexpected --version output: %q", out.String())
	}

	// 2. --help exits 0, unknown flag exits 2
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--help"}, func(string) string { return "" }, &out, &errBuf); code != 0 {
		t.Fatalf("--help exit code = %d, want 0", code)
	}
	if code := run([]string{"--bad-flag"}, func(string) string { return "" }, &out, &errBuf); code != 2 {
		t.Fatalf("--bad-flag exit code = %d, want 2", code)
	}

	// 3. Missing config file exits 1
	errBuf.Reset()
	if code := run([]string{"--config", filepath.Join(t.TempDir(), "missing.yaml")}, func(string) string { return "" }, &out, &errBuf); code != 1 {
		t.Fatalf("missing config exit code = %d, want 1", code)
	}

	// 4. --once --dry-run --zosmf-only executes scan cycle cleanly without touching local host
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--once", "--dry-run", "--zosmf-only"}, func(string) string { return "" }, &out, &errBuf); code != 0 {
		t.Fatalf("--once --dry-run --zosmf-only exit code = %d, stderr=%s", code, errBuf.String())
	}

	// 5. --scan-image dir:<tmp> --dry-run produces JSON snapshot and exits 0
	scanDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(scanDir, "requirements.txt"), []byte("flask==3.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--scan-image", "dir:" + scanDir, "--dry-run"}, func(string) string { return "" }, &out, &errBuf); code != 0 {
		t.Fatalf("--scan-image --dry-run exit code = %d, stderr=%s", code, errBuf.String())
	}
	var ciSnap model.Snapshot
	if err := json.Unmarshal(out.Bytes(), &ciSnap); err != nil {
		t.Fatalf("--scan-image output invalid JSON: %v", err)
	}

	// 6. --enroll-token + --enroll-dir wiring against in-memory mock enrollment transport
	enrollDir := t.TempDir()
	certPEM := makeSelfSignedPEMForMainTest(t, time.Now().UTC().Add(60*24*time.Hour))
	inMemEnrollClient := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			if r.URL.Path != "/api/v1/enrollment/enroll" {
				rec.WriteHeader(http.StatusNotFound)
				return rec.Result(), nil
			}
			var req struct {
				CSRPEM string `json:"csr_pem"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				rec.WriteHeader(http.StatusBadRequest)
				return rec.Result(), nil
			}
			signed := signCSRForMainTest(t, []byte(req.CSRPEM))
			_ = json.NewEncoder(rec).Encode(map[string]string{
				"client_cert_pem": string(signed),
				"ca_cert_pem":     string(certPEM),
				"common_name":     "agent:test-host",
				"not_after":       time.Now().UTC().Add(90 * 24 * time.Hour).Format(time.RFC3339),
				"app_name":        "enrolled-svc",
				"environment":     "prod",
				"team":            "platform",
			})
			return rec.Result(), nil
		}),
	}

	out.Reset()
	errBuf.Reset()
	code := runWithHTTPClient([]string{
		"--server", "https://karon.test.internal",
		"--enroll-token", "bootstrap-tok-123",
		"--enroll-dir", enrollDir,
		"--once",
		"--dry-run",
		"--zosmf-only",
	}, func(string) string { return "" }, &out, &errBuf, inMemEnrollClient)
	if code != 0 {
		t.Fatalf("enroll wiring exit code = %d, stderr=%s", code, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(enrollDir, "client.crt")); err != nil {
		t.Fatalf("expected enrolled client.crt on disk: %v", err)
	}

	// 7. Invalid TLS config (cert without key) fails fast with exit code 1
	badCfgPath := filepath.Join(t.TempDir(), "bad-tls.yaml")
	if err := os.WriteFile(badCfgPath, []byte("tls:\n  client_cert: /nonexistent.crt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	errBuf.Reset()
	if code := run([]string{"--config", badCfgPath, "--once", "--dry-run"}, func(string) string { return "" }, &out, &errBuf); code != 1 {
		t.Fatalf("invalid TLS config exit code = %d, want 1", code)
	}
}

func TestLandlockCLIFlagPrecedenceAndWiring(t *testing.T) {
	prev := runtime.GOMAXPROCS(0)
	defer runtime.GOMAXPROCS(prev)

	// 1. CLI --landlock overrides KARON_LANDLOCK env and YAML; allow-read merges deterministically.
	yamlPath := filepath.Join(t.TempDir(), "agent.yaml")
	if err := os.WriteFile(yamlPath, []byte("landlock:\n  mode: off\n  allow_read:\n    - /data/yaml\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var capturedCfg *agent.Config
	var capturedOpts agent.LandlockOptions
	prevLL := applyLandlockFn
	applyLandlockFn = func(cfg *agent.Config, opts agent.LandlockOptions) (agent.LandlockResult, error) {
		cp := *cfg
		capturedCfg = &cp
		capturedOpts = opts
		return agent.LandlockResult{Mode: cfg.Landlock.Mode}, nil
	}
	defer func() { applyLandlockFn = prevLL }()

	env := map[string]string{
		"KARON_LANDLOCK":            "strict",
		"KARON_LANDLOCK_ALLOW_READ": "/data/env1,/data/yaml",
	}
	getenv := func(k string) string { return env[k] }

	var out, errBuf bytes.Buffer
	code := run([]string{
		"--config", yamlPath,
		"--landlock", "auto",
		"--landlock-allow-read", "/data/cli1, /data/env1",
		"--once",
		"--dry-run",
		"--zosmf-only",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("run() exit code = %d, stderr=%s", code, errBuf.String())
	}
	if capturedCfg == nil {
		t.Fatal("expected applyLandlockFn to be invoked")
	}
	if capturedCfg.Landlock.Mode != agent.LandlockModeAuto {
		t.Fatalf("CLI mode override = %q, want auto", capturedCfg.Landlock.Mode)
	}
	wantAllow := []string{"/data/yaml", "/data/env1", "/data/cli1"}
	if strings.Join(capturedCfg.Landlock.AllowRead, ",") != strings.Join(wantAllow, ",") {
		t.Fatalf("merged allow_read = %v, want %v", capturedCfg.Landlock.AllowRead, wantAllow)
	}
	if capturedOpts.ConfigPath != yamlPath {
		t.Fatalf("capturedOpts.ConfigPath = %q, want %q", capturedOpts.ConfigPath, yamlPath)
	}
	if capturedOpts.EnrollDir != "" {
		t.Fatalf("expected empty EnrollDir when enrollment not configured, got %q", capturedOpts.EnrollDir)
	}

	// 2. Env overrides YAML when CLI --landlock is omitted.
	capturedCfg = nil
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--config", yamlPath, "--once", "--dry-run", "--zosmf-only"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("env override run() exit code = %d, stderr=%s", code, errBuf.String())
	}
	if capturedCfg.Landlock.Mode != agent.LandlockModeStrict {
		t.Fatalf("env mode override = %q, want strict", capturedCfg.Landlock.Mode)
	}

	// 3. Invalid --landlock mode exits 1 with clear message.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--landlock", "bogus", "--once", "--dry-run", "--zosmf-only"}, func(string) string { return "" }, &out, &errBuf)
	if code != 1 {
		t.Fatalf("invalid --landlock exit code = %d, want 1", code)
	}
	if !strings.Contains(errBuf.String(), "invalid landlock mode") {
		t.Fatalf("expected invalid mode error on stderr, got %q", errBuf.String())
	}

	// 4. --enroll-token without --enroll-dir passes defaultEnrollDir to Landlock options.
	capturedOpts = agent.LandlockOptions{}
	applyLandlockFn = func(cfg *agent.Config, opts agent.LandlockOptions) (agent.LandlockResult, error) {
		capturedOpts = opts
		return agent.LandlockResult{}, errors.New("stop-after-capture")
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--enroll-token", "tok-1", "--landlock", "off", "--once", "--dry-run"}, func(string) string { return "" }, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 on applyLandlock error, got %d", code)
	}
	if capturedOpts.EnrollDir != defaultEnrollDir {
		t.Fatalf("EnrollDir with --enroll-token = %q, want %q", capturedOpts.EnrollDir, defaultEnrollDir)
	}

	// 5. Real strict failure on non-Linux exits 1 with ErrLandlockUnsupported.
	if runtime.GOOS != "linux" {
		applyLandlockFn = agent.ApplyLandlock
		out.Reset()
		errBuf.Reset()
		code = run([]string{"--landlock", "strict", "--once", "--dry-run", "--zosmf-only"}, func(string) string { return "" }, &out, &errBuf)
		if code != 1 {
			t.Fatalf("non-Linux --landlock=strict exit code = %d, want 1", code)
		}
		if !strings.Contains(errBuf.String(), "landlock") {
			t.Fatalf("expected landlock error on stderr, got %q", errBuf.String())
		}
	}
}

func makeSelfSignedPEMForMainTest(t *testing.T, notAfter time.Time) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "karon-test-ca"},
		NotBefore:             time.Now().UTC().Add(-time.Hour),
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func signCSRForMainTest(t *testing.T, csrPEM []byte) []byte {
	t.Helper()
	blk, _ := pem.Decode(csrPEM)
	if blk == nil {
		t.Fatal("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "karon-test-ca"},
		NotBefore:             time.Now().UTC().Add(-time.Hour),
		NotAfter:              time.Now().UTC().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	certTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      csr.Subject,
		NotBefore:    time.Now().UTC().Add(-time.Minute),
		NotAfter:     time.Now().UTC().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, certTmpl, caTmpl, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
