package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/karon-sh/karon/internal/model"
	"pgregory.net/rapid"
)

// TestConfigOracle_AppMappingBoundaryAndEnvExpansion verifies Config invariants:
// 1. ResolveAppMapping respects directory path boundaries: PathPrefix "/srv/app" matches
//    "/srv/app" and "/srv/app/sub", NEVER sibling "/srv/app-two".
// 2. LoadConfig expands ${VAR} on ZOSMFTargets[i].Token (not only Username/Password).
// 3. expandBracedEnv expands valid POSIX env names [A-Za-z_][A-Za-z0-9_]* without corrupting
//    nested/literal "${...}" password characters (e.g. "p@ss${not a var}" or "x${a${REAL}}").
func TestConfigOracle_AppMappingBoundaryAndEnvExpansion(t *testing.T) {
	// Property 1: PathPrefix boundary isolation across sibling directories.
	rapid.Check(t, func(rt *rapid.T) {
		base := rapid.SampledFrom([]string{"/srv/app", "/opt/payments", "/var/www/site"}).Draw(rt, "base")
		siblingSuffix := rapid.SampledFrom([]string{"-two", "_v2", "2", ".bak"}).Draw(rt, "siblingSuffix")
		trailingSlash := rapid.Bool().Draw(rt, "trailingSlash")

		prefix := base
		if trailingSlash {
			prefix += "/"
		}
		cfg := &Config{
			App: model.AppMeta{Name: "default-app"},
			AppMappings: []AppMapping{
				{PathPrefix: prefix, AppName: "primary-app"},
			},
		}

		// Exact match (when no trailing slash) and nested child match MUST match.
		if !trailingSlash {
			if got, ok := cfg.ResolveAppMapping(base, ""); !ok || got != "primary-app" {
				rt.Fatalf("ResolveAppMapping(%q) with prefix %q = (%q, %v), want (primary-app, true)", base, prefix, got, ok)
			}
		}
		child := base + "/api/v1"
		if got, ok := cfg.ResolveAppMapping(child, ""); !ok || got != "primary-app" {
			rt.Fatalf("ResolveAppMapping(%q) with prefix %q = (%q, %v), want (primary-app, true)", child, prefix, got, ok)
		}

		// Sibling directory sharing the textual prefix MUST NOT match!
		sibling := base + siblingSuffix
		if got, ok := cfg.ResolveAppMapping(sibling, ""); ok || got != "default-app" {
			rt.Fatalf("PATH BOUNDARY BUG: ResolveAppMapping(%q) matched prefix %q -> (%q, %v)", sibling, prefix, got, ok)
		}
	})

	// 2. ZOSMFTargets[i].Token must expand ${ENV_VAR}.
	t.Setenv("KARON_TEST_ZOSMF_JWT", "eyJhbGciOiJSUzI1NiJ9.secret")
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.yaml")
	yamlBody := "zosmf_targets:\n  - name: zos-prod\n    url: https://zosmf.internal:10443\n    token: \"${KARON_TEST_ZOSMF_JWT}\"\n"
	if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if len(cfg.ZOSMFTargets) != 1 || cfg.ZOSMFTargets[0].Token != "eyJhbGciOiJSUzI1NiJ9.secret" {
		t.Fatalf("ZOSMFTargets[0].Token was not env-expanded: got %+v", cfg.ZOSMFTargets)
	}

	// 3. expandBracedEnv must preserve literal non-identifier ${...} sequences & nested ${...${VAR}}.
	t.Setenv("KARON_REAL_SECRET", "s3cr3t")
	if got := expandBracedEnv("p@ss${not a var}"); got != "p@ss${not a var}" {
		t.Fatalf("literal invalid ${...} corrupted: got %q", got)
	}
	if got := expandBracedEnv("pre${x${KARON_REAL_SECRET}}"); got != "pre${xs3cr3t}" {
		t.Fatalf("nested ${...${VAR}} corrupted: got %q, want pre${xs3cr3t}", got)
	}
}

// TestAIRuntimeOracle_PickleBoundaryAndModelExtraction verifies AI runtime detection invariants:
// 1. DetectUnsafePickleArtifacts NEVER false-positives on Portuguese ".pt" domains, ".pptx",
//    ".pt-br", or URL paths containing ".pt/", and deduplicates hits.
// 2. DetectUnsafePickleArtifacts catches real .pkl/.pickle/.pt/.pth files in Entrypoint, Cmdline, and ServedDir.
// 3. ExtractAIModelIdentifier prioritizes long --model* flags over Python's `-m <module>` even when
//    args is nil, supports underscored --model_name/--model_id/--model_path, and matches uppercase .GGUF/.SafeTensors.
func TestAIRuntimeOracle_PickleBoundaryAndModelExtraction(t *testing.T) {
	// Property 1: Benign strings containing ".pt" substring MUST NOT trigger unsafe-ml-pickle!
	rapid.Check(t, func(rt *rapid.T) {
		benign := rapid.SampledFrom([]string{
			"python3 serve.py --endpoint https://api.banco.pt/v1 --model llama.safetensors",
			"python3 serve.py --docs quarterly-report.pptx --locale pt-BR",
			"python3 /opt/app.pt-br/server.py --config config.pt.json",
			"python3 app.py --host payments.example.pt:443",
			"vllm serve meta-llama/Llama-3.1-8B --model-path /models/weights.gguf",
		}).Draw(rt, "benign")
		hits := DetectUnsafePickleArtifacts(model.ProcessInfo{
			Runtime: "python",
			Cmdline: benign,
		})
		if len(hits) != 0 {
			rt.Fatalf("FALSE POSITIVE unsafe-ml-pickle on %q: got hits=%v", benign, hits)
		}
	})

	// Real pickle artifacts (including .pickle in ServedDir) MUST be detected without duplicates.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "weights.pickle"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	hitsDir := DetectUnsafePickleArtifacts(model.ProcessInfo{Runtime: "python", ServedDir: dir})
	if len(hitsDir) != 1 || hitsDir[0] != "weights.pickle" {
		t.Fatalf("expected weights.pickle detected in ServedDir, got %v", hitsDir)
	}
	hitsDedup := DetectUnsafePickleArtifacts(model.ProcessInfo{
		Runtime:    "python",
		Entrypoint: "/models/bert.pth",
		Cmdline:    "python3 infer.py --model /models/bert.pth",
	})
	if len(hitsDedup) != 1 || hitsDedup[0] != ".pth" {
		t.Fatalf("expected single deduplicated [.pth] (not [.pt .pth .pt .pth]), got %v", hitsDedup)
	}

	// ExtractAIModelIdentifier with args==nil must prefer --model over python -m <module>
	// and handle uppercase model extensions.
	if got := ExtractAIModelIdentifier("python3 -m litellm.proxy --model meta-llama/Llama-3.1-8B", nil); got != "meta-llama/Llama-3.1-8B" {
		t.Fatalf("ExtractAIModelIdentifier(python -m litellm --model ...) = %q, want meta-llama/Llama-3.1-8B", got)
	}
	if got := ExtractAIModelIdentifier("llama-server /models/Qwen2.5-7B.GGUF", nil); got != "Qwen2.5-7B.GGUF" {
		t.Fatalf("ExtractAIModelIdentifier uppercase .GGUF = %q, want Qwen2.5-7B.GGUF", got)
	}
	if got := ExtractAIModelIdentifier("", []string{"python3", "serve.py", "--model_name", "mistralai/Mistral-7B"}); got != "mistralai/Mistral-7B" {
		t.Fatalf("ExtractAIModelIdentifier --model_name in args = %q", got)
	}
}

// TestConntrackOracle_LegacyFormatPortBoundsAndIPv6 verifies ParseConntrackTable invariants:
// 1. Legacy /proc/net/ip_conntrack lines starting directly with "tcp " (no "ipv4 2 " prefix) are parsed.
// 2. Ports > 65535 are rejected.
// 3. IPv6 addresses in localIPs / src / dst are canonicalized so "2001:0db8::1" matches "2001:db8::1".
// 4. Reply tuple's dport is NEVER mixed into an original tuple that had dport=0.
func TestConntrackOracle_LegacyFormatPortBoundsAndIPv6(t *testing.T) {
	// 1. Legacy ip_conntrack format (starts with "tcp ")
	legacy := "tcp      6 118 TIME_WAIT src=10.0.0.5 dst=10.0.0.20 sport=49122 dport=5432 src=10.0.0.20 dst=10.0.0.5 sport=5432 dport=49122 [ASSURED]\n"
	conns := ParseConntrackTable(legacy, map[string]bool{"10.0.0.5": true}, 10)
	if len(conns) != 1 || conns[0].RemoteIP != "10.0.0.20" || conns[0].RemotePort != 5432 {
		t.Fatalf("legacy ip_conntrack line dropped or misparsed: %+v", conns)
	}

	// 2. Port > 65535 must be rejected.
	badPort := "ipv4 2 tcp 6 118 ESTABLISHED src=10.0.0.5 dst=10.0.0.20 sport=49122 dport=70000 src=10.0.0.20 dst=10.0.0.5 sport=70000 dport=49122\n"
	if got := ParseConntrackTable(badPort, map[string]bool{"10.0.0.5": true}, 10); len(got) != 0 {
		t.Fatalf("invalid TCP port 70000 accepted: %+v", got)
	}

	// 3. IPv6 canonicalization for localIPs & deduplication.
	v6 := strings.Join([]string{
		"ipv6 10 tcp 6 118 ESTABLISHED src=2001:0db8::0001 dst=2001:0db8::0002 sport=49122 dport=5432 src=2001:0db8::0002 dst=2001:0db8::0001 sport=5432 dport=49122",
		"ipv6 10 tcp 6 118 TIME_WAIT src=2001:db8::1 dst=2001:db8::2 sport=49123 dport=5432 src=2001:db8::2 dst=2001:db8::1 sport=5432 dport=49123",
	}, "\n")
	v6Conns := ParseConntrackTable(v6, map[string]bool{"2001:db8::1": true}, 10)
	if len(v6Conns) != 1 || v6Conns[0].RemoteIP != "2001:db8::2" {
		t.Fatalf("IPv6 canonicalization/dedup failed: %+v", v6Conns)
	}

	// 4. Reply tuple dport must never leak when original tuple has dport=0.
	zeroOrigDport := "ipv4 2 tcp 6 118 ESTABLISHED src=10.0.0.5 dst=10.0.0.20 sport=49122 dport=0 src=10.0.0.20 dst=10.0.0.5 sport=5432 dport=443\n"
	if got := ParseConntrackTable(zeroOrigDport, map[string]bool{"10.0.0.5": true}, 10); len(got) != 0 {
		t.Fatalf("reply tuple dport leaked into zero-dport original tuple: %+v", got)
	}
}

// TestLicensesAndTruncateOracle_BalancedParensAndUTF8 verifies:
// 1. normalizeLicenseString never produces unbalanced parentheses from nested expressions like
//    "(MIT OR (Apache-2.0 AND BSD-3-Clause))".
// 2. truncate always returns valid UTF-8 for any valid UTF-8 input and any max (including negative).
func TestLicensesAndTruncateOracle_BalancedParensAndUTF8(t *testing.T) {
	// 1. Balanced parens in normalizeLicenseString
	nested := "(MIT OR (Apache-2.0 AND BSD-3-Clause))"
	got := normalizeLicenseString(nested)
	if got != "MIT OR (Apache-2.0 AND BSD-3-Clause)" {
		t.Fatalf("normalizeLicenseString(%q) = %q (unbalanced parentheses!)", nested, got)
	}
	twoGroups := "(MIT OR Apache-2.0) AND (BSD-2-Clause OR ISC)"
	if got2 := normalizeLicenseString(twoGroups); got2 != twoGroups {
		t.Fatalf("normalizeLicenseString(%q) stripped non-enclosing parens -> %q", twoGroups, got2)
	}

	// 2. Property: truncate always preserves valid UTF-8 and never exceeds max bytes.
	rapid.Check(t, func(rt *rapid.T) {
		parts := rapid.SliceOfN(rapid.SampledFrom([]string{"a", "é", "中", "🔒", " "}), 0, 24).Draw(rt, "parts")
		s := strings.Join(parts, "")
		max := rapid.IntRange(-2, 30).Draw(rt, "max")

		out := truncate(s, max)
		if !utf8.ValidString(out) {
			rt.Fatalf("truncate(%q, %d) produced invalid UTF-8: %q", s, max, out)
		}
		if max <= 0 {
			if out != "" {
				rt.Fatalf("truncate(%q, %d) = %q, want empty", s, max, out)
			}
			return
		}
		if len(out) > max || !strings.HasPrefix(s, out) {
			rt.Fatalf("truncate(%q, %d) = %q violated length/prefix invariant", s, max, out)
		}
	})
}
