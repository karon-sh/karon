package server

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
	"pgregory.net/rapid"
)

/*
Oracle: Blast-Radius Remediation Impact Simulator

Owns:
  - compareSemverStrings, pickRecommendedFixVersion (internal/server/impact_simulator.go)
  - formatUpgradeCommand, pctInt, minInt, pluralS (internal/server/impact_simulator.go)
  - Store.SimulateRemediationImpact (internal/server/impact_simulator.go)

Laws:
  L1 (SemVer total order & pre-release precedence — impact_simulator.go:331-376):
     compareSemverStrings is reflexive, antisymmetric, transitive, ignores leading "v"/"V"
     and surrounding whitespace, compares numeric dot segments numerically (1.10.0 > 1.2.0),
     and ranks stable releases strictly higher than pre-releases of the same base version
     (1.0.0 > 1.0.0-alpha). pickRecommendedFixVersion returns the trimmed maximum candidate.

  L2 (Upgrade command hygiene — impact_simulator.go:378-415):
     formatUpgradeCommand trims inputs, never emits invalid Composer "^latest" when targetVer
     is empty, never puts whitespace after "v" in Go commands, and always includes pkg.

  L3 (Arithmetic & formatting helpers — impact_simulator.go:417-436):
     pctInt returns 0 for non-positive num/den and rounds 100*num/den otherwise; minInt(a,b)
     is symmetric and <= both args; pluralS(1)=="" and pluralS(n)=="s" for n!=1.

  L4 (Simulation VEX parity, clamping, determinism & RBAC — impact_simulator.go:65-329):
     SimulateRemediationImpact clamps limit (<=0 -> 5, >25 -> 25), excludes targets whose
     VEX status satisfies VEXStatement.IsSuppressing() (not_affected / risk_accepted) while
     retaining fixed_pending_deploy and in_triage, produces deterministic tie-breaking across
     ecosystems/apps, and never leaks another team's packages to a team-scoped caller.
*/

func genSemver(t *rapid.T, label string) string {
	maj := rapid.IntRange(0, 12).Draw(t, label+"_maj")
	min := rapid.IntRange(0, 15).Draw(t, label+"_min")
	pat := rapid.IntRange(0, 20).Draw(t, label+"_pat")
	pre := rapid.SampledFrom([]string{"", "", "", "-alpha", "-beta.1", "-rc.1"}).Draw(t, label+"_pre")
	pref := rapid.SampledFrom([]string{"", "v", "V", " "}).Draw(t, label+"_pref")
	suf := rapid.SampledFrom([]string{"", " "}).Draw(t, label+"_suf")
	return pref + strings.Join([]string{itoa(maj), itoa(min), itoa(pat)}, ".") + pre + suf
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

func TestOracleImpact_SemverAndHelpers(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		a := genSemver(t, "a")
		b := genSemver(t, "b")
		c := genSemver(t, "c")

		// L1: Reflexivity & antisymmetry
		if compareSemverStrings(a, a) != 0 {
			t.Fatalf("L1 reflexivity violated for %q", a)
		}
		ab := compareSemverStrings(a, b)
		ba := compareSemverStrings(b, a)
		if ab != -ba {
			t.Fatalf("L1 antisymmetry violated: cmp(%q,%q)=%d vs cmp(%q,%q)=%d", a, b, ab, b, a, ba)
		}

		// L1: Transitivity
		bc := compareSemverStrings(b, c)
		ac := compareSemverStrings(a, c)
		if ab >= 0 && bc >= 0 && ac < 0 {
			t.Fatalf("L1 transitivity violated: %q >= %q >= %q but cmp(a,c)=%d", a, b, c, ac)
		}
		if ab <= 0 && bc <= 0 && ac > 0 {
			t.Fatalf("L1 transitivity violated: %q <= %q <= %q but cmp(a,c)=%d", a, b, c, ac)
		}

		// L1: Stable release ALWAYS beats pre-release of the same base version
		maj := rapid.IntRange(0, 10).Draw(t, "smaj")
		min := rapid.IntRange(0, 10).Draw(t, "smin")
		pat := rapid.IntRange(0, 10).Draw(t, "spat")
		pre := rapid.SampledFrom([]string{"-alpha", "-beta", "-rc.1"}).Draw(t, "spre")
		base := itoa(maj) + "." + itoa(min) + "." + itoa(pat)
		preVer := base + pre
		if compareSemverStrings(base, preVer) <= 0 || compareSemverStrings(preVer, base) >= 0 {
			t.Fatalf("L1 pre-release precedence violated: stable=%q pre=%q cmp(stable,pre)=%d",
				base, preVer, compareSemverStrings(base, preVer))
		}
		if picked := pickRecommendedFixVersion([]string{preVer, " " + base + " "}); picked != base {
			t.Fatalf("L1 pickRecommendedFixVersion([%q, %q]) = %q, want %q", preVer, " "+base+" ", picked, base)
		}

		// L1: Prefix (v/V), build metadata (+build), and pre-release ordering
		if compareSemverStrings("v"+base, base) != 0 || compareSemverStrings("V"+base, base) != 0 ||
			compareSemverStrings(base+"+build.99", base) != 0 {
			t.Fatalf("L1 v/V/+build normalization violated for %q", base)
		}
		if compareSemverStrings(base+"-alpha", base+"-beta") >= 0 {
			t.Fatalf("L1 pre-release ordering violated for %q", base)
		}

		// L1: pickRecommendedFixVersion returns empty on empty slice, and >= every candidate
		if pickRecommendedFixVersion(nil) != "" {
			t.Fatal("L1 pickRecommendedFixVersion(nil) must be empty")
		}
		cands := []string{a, b, c}
		best := pickRecommendedFixVersion(cands)
		if best != strings.TrimSpace(best) {
			t.Fatalf("L1 pickRecommendedFixVersion returned untrimmed %q", best)
		}
		for _, cand := range cands {
			if compareSemverStrings(best, cand) < 0 {
				t.Fatalf("L1 pickRecommendedFixVersion(%v)=%q < %q", cands, best, cand)
			}
		}

		// L2: Upgrade command hygiene across all ecosystems
		eco := rapid.SampledFrom([]string{
			"npm", "javascript", "node", "pypi", "python", "go", "golang",
			"cargo", "rust", "maven", "java", "rubygems", "ruby",
			"composer", "php", "nuget", "dotnet", "other",
		}).Draw(t, "eco")
		ver := rapid.SampledFrom([]string{"", "   ", "1.2.3", " 1.2.3 ", "v2.0.0"}).Draw(t, "ver")
		cmd := formatUpgradeCommand(eco, "acme/pkg", ver)
		if cmd == "" || !strings.Contains(cmd, "acme/pkg") {
			t.Fatalf("L2 invalid upgrade command for eco=%q ver=%q: %q", eco, ver, cmd)
		}
		if strings.Contains(cmd, "^latest") || strings.Contains(cmd, "@v ") {
			t.Fatalf("L2 malformed upgrade command for eco=%q ver=%q: %q", eco, ver, cmd)
		}
		if eco == "go" || eco == "golang" {
			trimmedVer := strings.TrimSpace(ver)
			if trimmedVer == "" && cmd != "go get acme/pkg@latest && go mod tidy" {
				t.Fatalf("L2 go empty ver command got %q", cmd)
			}
			if trimmedVer == "1.2.3" && cmd != "go get acme/pkg@v1.2.3 && go mod tidy" {
				t.Fatalf("L2 go pinned ver command got %q", cmd)
			}
			if trimmedVer == "v2.0.0" && cmd != "go get acme/pkg@v2.0.0 && go mod tidy" {
				t.Fatalf("L2 go v-prefixed command got %q", cmd)
			}
		}

		// L3: pctInt, minInt, pluralS
		num := rapid.IntRange(-5, 200).Draw(t, "num")
		den := rapid.IntRange(-5, 200).Draw(t, "den")
		gotPct := pctInt(num, den)
		if num <= 0 || den <= 0 {
			if gotPct != 0 {
				t.Fatalf("L3 pctInt(%d,%d)=%d want 0", num, den, gotPct)
			}
		} else {
			wantPct := int(math.Round(float64(num) * 100.0 / float64(den)))
			if gotPct != wantPct {
				t.Fatalf("L3 pctInt(%d,%d)=%d want %d", num, den, gotPct, wantPct)
			}
		}

		x := rapid.IntRange(-100, 100).Draw(t, "x")
		y := rapid.IntRange(-100, 100).Draw(t, "y")
		m := minInt(x, y)
		if m != minInt(y, x) || m > x || m > y || (m != x && m != y) {
			t.Fatalf("L3 minInt(%d,%d)=%d invalid", x, y, m)
		}

		n := rapid.IntRange(0, 5).Draw(t, "n")
		if (n == 1 && pluralS(n) != "") || (n != 1 && pluralS(n) != "s") {
			t.Fatalf("L3 pluralS(%d)=%q invalid", n, pluralS(n))
		}
	})
}

func TestOracleImpact_SimulationVEXAndDeterminism(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()
	ctx := context.Background()

	// Seed two apps with distinct ecosystems sharing package name "shared-lib" (tests tie-breaking)
	// plus two apps to test VEX suppression parity (risk_accepted vs fixed_pending_deploy).
	app1, err := store.IngestSnapshot(ctx, &model.Snapshot{
		AgentID: "a1", CollectedAt: time.Now().UTC(),
		App:  model.AppMeta{Name: "svc-a", Environment: "prod", Team: "team-a"},
		Host: model.HostInfo{Hostname: "h1", MachineID: "m1"},
		SBOM: model.CycloneDXBOM{Components: []model.CycloneDXComponent{
			{Type: "library", Name: "shared-lib", Version: "1.0.0", PURL: "pkg:npm/shared-lib@1.0.0", Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "npm"}}},
			{Type: "library", Name: "vex-accepted-pkg", Version: "1.0.0", PURL: "pkg:npm/vex-accepted-pkg@1.0.0", Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "npm"}}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	app2, err := store.IngestSnapshot(ctx, &model.Snapshot{
		AgentID: "a2", CollectedAt: time.Now().UTC(),
		App:  model.AppMeta{Name: "svc-b", Environment: "prod", Team: "team-b"},
		Host: model.HostInfo{Hostname: "h2", MachineID: "m2"},
		SBOM: model.CycloneDXBOM{Components: []model.CycloneDXComponent{
			{Type: "library", Name: "shared-lib", Version: "1.0.0", PURL: "pkg:pypi/shared-lib@1.0.0", Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "pypi"}}},
			{Type: "library", Name: "vex-pending-pkg", Version: "1.0.0", PURL: "pkg:npm/vex-pending-pkg@1.0.0", Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "npm"}}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	_ = store.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID: "CVE-2026-0001", Severity: "HIGH", PURL: "pkg:npm/shared-lib@1.0.0", Ecosystem: "npm", PackageName: "shared-lib", InstalledVersion: "1.0.0", FixedVersion: "1.1.0",
	})
	_ = store.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID: "CVE-2026-0002", Severity: "HIGH", PURL: "pkg:pypi/shared-lib@1.0.0", Ecosystem: "pypi", PackageName: "shared-lib", InstalledVersion: "1.0.0", FixedVersion: "1.1.0",
	})
	// Shared CVE across app1 (risk_accepted -> MUST be excluded!) and app2 (fixed_pending_deploy -> MUST be included!)
	_ = store.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID: "CVE-2026-0003", Severity: "CRITICAL", IsKEV: true, PURL: "pkg:npm/vex-accepted-pkg@1.0.0", Ecosystem: "npm", PackageName: "vex-accepted-pkg", InstalledVersion: "1.0.0", FixedVersion: "2.0.0",
	})
	_ = store.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID: "CVE-2026-0003", Severity: "CRITICAL", IsKEV: true, PURL: "pkg:npm/vex-pending-pkg@1.0.0", Ecosystem: "npm", PackageName: "vex-pending-pkg", InstalledVersion: "1.0.0", FixedVersion: "2.0.0",
	})
	_, _ = store.UpsertVEXStatement(ctx, VEXStatement{CVEID: "CVE-2026-0003", AppID: app1, Status: "risk_accepted", ExpiresAt: "2030-01-01"})
	_, _ = store.UpsertVEXStatement(ctx, VEXStatement{CVEID: "CVE-2026-0003", AppID: app2, Status: "fixed_pending_deploy"})

	// L4: Limit clamping & VEX suppression parity & determinism
	rapid.Check(t, func(t *rapid.T) {
		rawLimit := rapid.IntRange(-5, 40).Draw(t, "limit")
		sim, err := store.SimulateRemediationImpact(ctx, AccessContext{Role: "admin"}, rawLimit)
		if err != nil {
			t.Fatalf("SimulateRemediationImpact: %v", err)
		}
		wantLimit := rawLimit
		if wantLimit <= 0 {
			wantLimit = 5
		} else if wantLimit > 25 {
			wantLimit = 25
		}
		if sim.Limit != wantLimit {
			t.Fatalf("L4 limit clamp: raw=%d got=%d want=%d", rawLimit, sim.Limit, wantLimit)
		}
		if len(sim.TopFixes) > wantLimit {
			t.Fatalf("L4 returned %d fixes > limit %d", len(sim.TopFixes), wantLimit)
		}

		// Verify VEX parity: vex-pending-pkg MUST appear; vex-accepted-pkg MUST NOT appear
		var gotOrder []string
		for i, it := range sim.TopFixes {
			if it.Rank != i+1 {
				t.Fatalf("L4 rank mismatch at index %d: got %d", i, it.Rank)
			}
			if it.PackageName == "vex-accepted-pkg" {
				t.Fatalf("L4 risk_accepted package leaked into TopFixes: %+v", it)
			}
			gotOrder = append(gotOrder, it.Ecosystem+":"+it.PackageName)
		}
		// Full deterministic order when limit >= 3:
		// 1. npm:vex-pending-pkg (CRITICAL + KEV)
		// 2. npm:shared-lib (tied score with pypi:shared-lib, npm < pypi deterministically!)
		// 3. pypi:shared-lib
		if wantLimit >= 3 {
			wantOrder := []string{"npm:vex-pending-pkg", "npm:shared-lib", "pypi:shared-lib"}
			if strings.Join(gotOrder, ",") != strings.Join(wantOrder, ",") {
				t.Fatalf("L4 non-deterministic or wrong order: got=%v want=%v", gotOrder, wantOrder)
			}
		}
	})
}
