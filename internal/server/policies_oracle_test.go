package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/karon-sh/karon/internal/model"
	"pgregory.net/rapid"
)

/*
Oracle: Policy-as-Code Evaluation & Container Image Pinning

Owns:
  - classifyContainerImageSpec (internal/server/policies.go)
  - LoadPolicyRulesStrict, LoadPolicyRules (internal/server/policies.go)
  - Store.EvaluatePolicies, Store.EvaluateCandidateSnapshot (internal/server/policies.go)

Laws:
  L1 (Container image pinning & mutable tags — policies.go:646-673):
     classifyContainerImageSpec strips OCI scheme prefixes (case-insensitive) and returns
     (false, false) for empty/scheme-only refs or refs pinned to a valid hex @sha256 digest
     (>=32 hex chars) with a non-empty repository; returns (true, true) for untagged or
     mutable tags ("", latest, main, master, dev, edge, nightly); returns (false, true)
     for explicit non-mutable tags without a digest.

  L2 (Threshold normalization & report accounting — policies.go:169-480, 484-644):
     Both EvaluatePolicies and EvaluateCandidateSnapshot normalize empty/whitespace failOn
     to "high", skip disabled rules, satisfy TotalRules == PassedRules + FailedRules and
     TotalViolations == sum(ViolationCount), and set OverallStatus == "FAIL" iff at least
     one failing rule has sevLevel(rule.Severity) >= sevLevel(failOn).

  L3 (Environment filtering parity & nil safety — policies.go:197-199, 484-644):
     EvaluateCandidateSnapshot rejects a nil snapshot without panicking, and enforces
     rule.Environment identically to EvaluatePolicies so prod-only rules produce zero
     violations for non-prod candidate snapshots (e.g. staging/dev).

  L4 (YAML policy loader — policies.go:138-166):
     LoadPolicyRulesStrict returns DefaultPolicyRules on empty/whitespace path and errors
     on missing files, invalid YAML, or zero-rule YAML; LoadPolicyRules falls back to
     DefaultPolicyRules on any error.
*/

func TestOraclePolicies_ContainerImageSpec(t *testing.T) {
	t.Parallel()
	validHex32 := "0123456789abcdef0123456789ABCDEF"
	validHex64 := "0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789ABCDEF"
	shortHex31 := "0123456789abcdef0123456789abcde"

	// Boundary checks: exact 32-char hex digest (pinned), 31-char (unpinned), digest without repo (unpinned)
	if isL, unp := classifyContainerImageSpec("nginx@sha256:"+validHex32, ""); isL || unp {
		t.Fatalf("L1 32-char hex digest should be pinned, got (%v,%v)", isL, unp)
	}
	if _, unp := classifyContainerImageSpec("nginx@sha256:"+shortHex31, ""); !unp {
		t.Fatal("L1 31-char digest must be unpinned")
	}
	if _, unp := classifyContainerImageSpec("@sha256:"+validHex64, ""); !unp {
		t.Fatal("L1 digest with empty repo must be unpinned")
	}

	rapid.Check(t, func(t *rapid.T) {
		scheme := rapid.SampledFrom([]string{"", "docker://", "docker-pullable://", "containerd://", "cri-o://", "DOCKER://"}).Draw(t, "scheme")
		repo := rapid.SampledFrom([]string{
			"nginx",
			"ghcr.io/karon-sh/karon-server",
			"registry.internal:5000/payments/api",
			"127.0.0.1:5000/app",
		}).Draw(t, "repo")
		kind := rapid.IntRange(0, 5).Draw(t, "kind")

		var ref string
		var wantLatest, wantUnpinned bool
		switch kind {
		case 0: // Empty or scheme-only -> (false, false)
			ref = scheme + rapid.SampledFrom([]string{"", "   "}).Draw(t, "blank")
			wantLatest, wantUnpinned = false, false
		case 1: // Pinned with valid hex @sha256 digest -> (false, false)
			optTag := rapid.SampledFrom([]string{"", ":1.25", ":latest"}).Draw(t, "optTag")
			ref = scheme + repo + optTag + "@sha256:" + rapid.SampledFrom([]string{validHex32, validHex64}).Draw(t, "hex")
			wantLatest, wantUnpinned = false, false
		case 2: // Invalid non-hex @sha256 digest -> MUST NOT be treated as pinned!
			ref = scheme + repo + "@sha256:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
			wantLatest, wantUnpinned = false, true
		case 3: // Untagged (including registry:port with no tag) -> (true, true)
			ref = scheme + repo
			wantLatest, wantUnpinned = true, true
		case 4: // Mutable tag -> (true, true)
			tag := rapid.SampledFrom([]string{"", "latest", "LATEST", "main", "master", "dev", "edge", "nightly"}).Draw(t, "mutTag")
			ref = scheme + repo + ":" + tag
			wantLatest, wantUnpinned = true, true
		case 5: // Immutable-looking version tag without digest -> (false, true)
			tag := rapid.SampledFrom([]string{"1.25.4", "v2.0.0", "2026.12", "sha-abc1234"}).Draw(t, "verTag")
			ref = scheme + repo + ":" + tag
			wantLatest, wantUnpinned = false, true
		}

		// Test via specRef OR fallback to resolvedRef when specRef is blank
		var gotLatest, gotUnpinned bool
		if rapid.Bool().Draw(t, "useSpec") {
			gotLatest, gotUnpinned = classifyContainerImageSpec(ref, "ignored:latest")
			// When specRef is blank/whitespace, classifyContainerImageSpec falls back to resolvedRef
			if strings.TrimSpace(ref) == "" {
				gotLatest, gotUnpinned = classifyContainerImageSpec("", ref)
			}
		} else {
			gotLatest, gotUnpinned = classifyContainerImageSpec("   ", ref)
		}

		if gotLatest != wantLatest || gotUnpinned != wantUnpinned {
			t.Fatalf("L1 violated for ref=%q (kind=%d): got=(isLatest=%v, unpinned=%v) want=(%v, %v)",
				ref, kind, gotLatest, gotUnpinned, wantLatest, wantUnpinned)
		}
	})
}

func TestOraclePolicies_CandidateSnapshotAndThresholds(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()
	ctx := context.Background()

	// L3: Nil snapshot must return error, never panic
	if _, err := store.EvaluateCandidateSnapshot(ctx, DefaultPolicyRules(), "ci", nil, "high"); err == nil {
		t.Fatal("L3 expected error on nil snapshot")
	}

	sevs := []string{"critical", "high", "medium", "low"}
	sevRank := func(s string) int {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "critical":
			return 4
		case "high":
			return 3
		case "medium":
			return 2
		default:
			return 1
		}
	}

	rapid.Check(t, func(t *rapid.T) {
		snapEnv := rapid.SampledFrom([]string{"prod", "staging", "dev", "PROD"}).Draw(t, "snapEnv")
		ruleEnv := rapid.SampledFrom([]string{"", "prod", "staging"}).Draw(t, "ruleEnv")
		ruleSev := rapid.SampledFrom(sevs).Draw(t, "ruleSev")
		ruleEnabled := rapid.Bool().Draw(t, "ruleEnabled")
		failOnRaw := rapid.SampledFrom([]string{"", "   ", "critical", "HIGH", "medium", "low"}).Draw(t, "failOn")
		hasEOL := rapid.Bool().Draw(t, "hasEOL")
		hasLatest := rapid.Bool().Draw(t, "hasLatest")
		hasCritPosture := rapid.Bool().Draw(t, "hasCritPosture")

		rtVer := "21.0.2"
		if hasEOL {
			rtVer = "1.8.0_372"
		}
		imgSpec := "ghcr.io/karon/app:1.0@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		if hasLatest {
			imgSpec = "ghcr.io/karon/app:latest"
		}
		var findings []model.SecurityFinding
		if hasCritPosture {
			findings = append(findings, model.SecurityFinding{
				CheckID: "exposed-jdwp", Severity: "CRITICAL", Title: "JDWP exposed",
			})
		}

		snap := &model.Snapshot{
			App: model.AppMeta{Name: "cand-svc", Environment: snapEnv, Team: "core"},
			Processes: []model.ProcessInfo{{
				Name: "java", Runtime: "java", RuntimeVersion: rtVer, ImageSpec: imgSpec,
			}},
			SecurityFindings: findings,
		}

		rules := []PolicyRule{
			{ID: "r-eol", Name: "EOL", Severity: ruleSev, Enabled: ruleEnabled, Type: "no_prod_eol", Environment: ruleEnv},
			{ID: "r-tag", Name: "Tags", Severity: ruleSev, Enabled: true, Type: "no_mutable_container_tags", Environment: ruleEnv},
			{ID: "r-pos", Name: "Posture", Severity: "critical", Enabled: true, Type: "no_critical_posture", Environment: ruleEnv},
		}

		rep, err := store.EvaluateCandidateSnapshot(ctx, rules, "ci", snap, failOnRaw)
		if err != nil {
			t.Fatalf("EvaluateCandidateSnapshot failed: %v", err)
		}

		// L2: failOn normalization
		wantFailOn := strings.ToLower(strings.TrimSpace(failOnRaw))
		if wantFailOn == "" {
			wantFailOn = "high"
		}
		if rep.FailOnThreshold != wantFailOn {
			t.Fatalf("L2 FailOnThreshold: raw=%q got=%q want=%q", failOnRaw, rep.FailOnThreshold, wantFailOn)
		}

		// L2: Accounting invariants
		wantTotal := 2
		if ruleEnabled {
			wantTotal = 3
		}
		if rep.TotalRules != wantTotal || rep.PassedRules+rep.FailedRules != rep.TotalRules || len(rep.Results) != rep.TotalRules {
			t.Fatalf("L2 rule count accounting violated: %+v", rep)
		}

		envMatches := ruleEnv == "" || strings.EqualFold(snapEnv, ruleEnv)
		sumViol := 0
		wantOverall := "PASS"
		for _, r := range rep.Results {
			sumViol += r.ViolationCount
			if r.ViolationCount != len(r.Violations) {
				t.Fatalf("L2 ViolationCount != len(Violations): %+v", r)
			}
			// L3: When ruleEnv doesn't match snapEnv, MUST produce 0 violations!
			if !envMatches && r.ViolationCount != 0 {
				t.Fatalf("L3 environment filter violated: snapEnv=%q ruleEnv=%q rule=%s got %d violations",
					snapEnv, ruleEnv, r.Rule.ID, r.ViolationCount)
			}
			// Exact expected violation count per rule
			var wantCount int
			if envMatches {
				switch r.Rule.Type {
				case "no_prod_eol":
					if hasEOL {
						wantCount = 1
					}
				case "no_mutable_container_tags":
					if hasLatest {
						wantCount = 1
					}
				case "no_critical_posture":
					if hasCritPosture {
						wantCount = 1
					}
				}
			}
			if r.ViolationCount != wantCount {
				t.Fatalf("L2/L3 rule %s violation count=%d want=%d (envMatches=%v)", r.Rule.ID, r.ViolationCount, wantCount, envMatches)
			}
			if r.ViolationCount > 0 && sevRank(r.Rule.Severity) >= sevRank(wantFailOn) {
				wantOverall = "FAIL"
			}
		}
		if sumViol != rep.TotalViolations {
			t.Fatalf("L2 TotalViolations=%d != sum=%d", rep.TotalViolations, sumViol)
		}
		if rep.OverallStatus != wantOverall {
			t.Fatalf("L2 OverallStatus=%q want=%q (failOn=%q results=%+v)", rep.OverallStatus, wantOverall, wantFailOn, rep.Results)
		}
	})

	// L2 on EvaluatePolicies: whitespace failOn defaults to "high"
	repEval, err := store.EvaluatePolicies(ctx, DefaultPolicyRules(), "defaults", "", "   ")
	if err != nil {
		t.Fatalf("EvaluatePolicies failed: %v", err)
	}
	if repEval.FailOnThreshold != "high" {
		t.Fatalf("L2 EvaluatePolicies whitespace failOn got %q, want high", repEval.FailOnThreshold)
	}

	// L4: LoadPolicyRulesStrict & LoadPolicyRules edge cases
	dir := t.TempDir()
	if rules, src, err := LoadPolicyRulesStrict("   "); err != nil || len(rules) == 0 || src != "built-in-enterprise-defaults" {
		t.Fatalf("L4 empty path failed: len=%d src=%q err=%v", len(rules), src, err)
	}
	if _, _, err := LoadPolicyRulesStrict(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatal("L4 missing file must fail")
	}
	badYAML := filepath.Join(dir, "bad.yaml")
	_ = os.WriteFile(badYAML, []byte("rules: [unclosed"), 0o600)
	if _, _, err := LoadPolicyRulesStrict(badYAML); err == nil {
		t.Fatal("L4 invalid YAML must fail")
	}
	zeroYAML := filepath.Join(dir, "zero.yaml")
	_ = os.WriteFile(zeroYAML, []byte("rules: []\n"), 0o600)
	if _, _, err := LoadPolicyRulesStrict(zeroYAML); err == nil {
		t.Fatal("L4 zero-rule YAML must fail")
	}
	if fallbackRules, fallbackSrc := LoadPolicyRules(zeroYAML); len(fallbackRules) != len(DefaultPolicyRules()) || fallbackSrc != "built-in-enterprise-defaults" {
		t.Fatalf("L4 LoadPolicyRules fallback mismatch: len=%d src=%q", len(fallbackRules), fallbackSrc)
	}
}
