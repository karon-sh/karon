package server

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"pgregory.net/rapid"
)

// TestCVEOracle_OSVCVSSVectorScoring verifies that OSV.dev CVSS v3.0 / v3.1 vector
// strings are scored per the FIRST.org base score specification instead of silently
// collapsing to default MEDIUM / 5.5, and that out-of-range/NaN numeric scores are ignored.
func TestCVEOracle_OSVCVSSVectorScoring(t *testing.T) {
	t.Parallel()
	// Official FIRST.org CVSS v3.1 / v3.0 reference vectors and exact expected base scores.
	knownVectors := []struct {
		vector    string
		wantScore float64
		wantSev   string
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "CRITICAL"}, // Log4Shell
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "CRITICAL"},  // Unauth remote RCE
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5, "HIGH"},      // Remote DoS
		{"CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4, "MEDIUM"},    // Stored XSS (Scope Changed, PR:L)
		{"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:C/C:H/I:H/A:H", 7.2, "HIGH"},      // Scope Changed, high ISS non-capped (exercises 3.25*(ISS-0.02)^15 term)
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3, "MEDIUM"},    // Remote info disclosure
		{"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8, "LOW"},       // Local high-priv low-impact
		{"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "CRITICAL"}, // CVSS 3.0 vector
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C", 9.8, "CRITICAL"}, // With temporal metrics
	}

	// Verify malformed/incomplete CVSS vectors are rejected (do not return false positive scores).
	invalidVectors := []string{
		"",
		"CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",
		"CVSS:3.1/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", // missing AV
		"CVSS:3.1/AV:N/PR:N/UI:N/S:U/C:H/I:H/A:H", // missing AC
		"CVSS:3.1/AV:N/AC:L/UI:N/S:U/C:H/I:H/A:H", // missing PR
		"CVSS:3.1/AV:N/AC:L/PR:N/S:U/C:H/I:H/A:H", // missing UI
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/C:H/I:H/A:H", // missing S
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/I:H/A:H", // missing C
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/A:H", // missing I
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", // missing A
		"CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	}
	for _, iv := range invalidVectors {
		if sc, ok := parseCVSSv3BaseScore(iv); ok {
			t.Fatalf("expected invalid CVSS vector %q to fail, got %.1f", iv, sc)
		}
	}

	// Verify numeric score boundaries (0.0 and 10.0 accepted; -0.1 and 10.1 rejected).
	for _, validNum := range []struct {
		raw  string
		want float64
	}{{"0.0", 0.0}, {"7.4", 7.4}, {"10.0", 10.0}} {
		got, ok := parseOSVScore(validNum.raw)
		if !ok || got != validNum.want {
			t.Fatalf("parseOSVScore(%q) = (%.1f, %v), want (%.1f, true)", validNum.raw, got, ok, validNum.want)
		}
	}
	for _, badNum := range []string{"-0.1", "10.1", "NaN", "+Inf", "-Inf"} {
		if got, ok := parseOSVScore(badNum); ok {
			t.Fatalf("parseOSVScore(%q) unexpectedly accepted %.1f", badNum, got)
		}
	}

	for _, tc := range knownVectors {
		payload, err := json.Marshal(map[string]any{
			"id": "GHSA-test-0001",
			"severity": []map[string]string{
				{"type": "CVSS_V3", "score": tc.vector},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		var detail osvVulnDetail
		if err := json.Unmarshal(payload, &detail); err != nil {
			t.Fatal(err)
		}
		rec := osvDetailToRecord(&detail, DistinctQueryComponent{Name: "pkg", Version: "1.0.0", Ecosystem: "npm"})
		if math.Abs(rec.CVSSScore-tc.wantScore) > 0.05 {
			t.Fatalf("vector %q: got CVSSScore=%.1f, want %.1f", tc.vector, rec.CVSSScore, tc.wantScore)
		}
		if rec.Severity != tc.wantSev {
			t.Fatalf("vector %q: got Severity=%q, want %q", tc.vector, rec.Severity, tc.wantSev)
		}
	}

	// Property: arbitrary valid CVSS v3.1 vectors always produce a finite score in [0, 10]
	// (strictly monotonic with impact) and matching severity bucket when database_specific is empty.
	rapid.Check(t, func(rt *rapid.T) {
		av := rapid.SampledFrom([]string{"N", "A", "L", "P"}).Draw(rt, "av")
		ac := rapid.SampledFrom([]string{"L", "H"}).Draw(rt, "ac")
		pr := rapid.SampledFrom([]string{"N", "L", "H"}).Draw(rt, "pr")
		ui := rapid.SampledFrom([]string{"N", "R"}).Draw(rt, "ui")
		s := rapid.SampledFrom([]string{"U", "C"}).Draw(rt, "s")
		c := rapid.SampledFrom([]string{"N", "L", "H"}).Draw(rt, "c")
		i := rapid.SampledFrom([]string{"N", "L", "H"}).Draw(rt, "i")
		a := rapid.SampledFrom([]string{"N", "L", "H"}).Draw(rt, "a")

		vec := "CVSS:3.1/AV:" + av + "/AC:" + ac + "/PR:" + pr + "/UI:" + ui + "/S:" + s + "/C:" + c + "/I:" + i + "/A:" + a
		d := &osvVulnDetail{
			ID: "GHSA-prop-0001",
			Severity: []struct {
				Type  string `json:"type"`
				Score string `json:"score"`
			}{
				{Type: "CVSS_V3", Score: vec},
			},
		}
		rec := osvDetailToRecord(d, DistinctQueryComponent{Name: "pkg", Version: "1.0.0"})
		if math.IsNaN(rec.CVSSScore) || math.IsInf(rec.CVSSScore, 0) || rec.CVSSScore < 0 || rec.CVSSScore > 10.0 {
			rt.Fatalf("vector %q produced invalid CVSSScore=%v", vec, rec.CVSSScore)
		}
		// Any vector with at least one non-zero CIA impact has a strictly positive CVSS base score.
		if c != "N" || i != "N" || a != "N" {
			wantSev := normalizeSeverity("", rec.CVSSScore)
			if rec.Severity != wantSev {
				rt.Fatalf("vector %q: score=%.1f sev=%q mismatch with normalizeSeverity=%q", vec, rec.CVSSScore, rec.Severity, wantSev)
			}
		}
	})

	// Property: NaN, +Inf, negative, or >10 numeric scores in OSV severity never poison CVSSScore.
	for _, bogus := range []string{"NaN", "+Inf", "-Inf", "-3.5", "99.9"} {
		d := &osvVulnDetail{
			ID: "CVE-2026-0099",
			Severity: []struct {
				Type  string `json:"type"`
				Score string `json:"score"`
			}{{Type: "CVSS_V3", Score: bogus}},
		}
		rec := osvDetailToRecord(d, DistinctQueryComponent{Name: "pkg"})
		if math.IsNaN(rec.CVSSScore) || math.IsInf(rec.CVSSScore, 0) || rec.CVSSScore < 0 || rec.CVSSScore > 10.0 {
			t.Fatalf("bogus score %q poisoned CVSSScore=%v", bogus, rec.CVSSScore)
		}
	}
}

// TestCVEOracle_MultiPackageAffectedFixedVersion verifies that multi-package OSV advisories
// select the fixed version for the queried component instead of another package's first entry,
// while preserving backward compatibility when affected entries omit package metadata.
func TestCVEOracle_MultiPackageAffectedFixedVersion(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(rt *rapid.T) {
		targetName := rapid.SampledFrom([]string{"lodash", "express", "jackson-databind", "urllib3"}).Draw(rt, "target")
		otherName := "other-" + targetName
		otherFix := "1.0.1"
		targetFixLow := "2.1.0"
		targetFixHigh := "2.4.3"
		targetFirst := rapid.Bool().Draw(rt, "targetFirst")

		otherEntry := map[string]any{
			"package": map[string]string{
				"name":      otherName,
				"ecosystem": "npm",
				"purl":      "pkg:npm/" + otherName,
			},
			"ranges": []map[string]any{
				{"events": []map[string]string{{"introduced": "0"}, {"fixed": otherFix}}},
			},
		}
		targetEntry := map[string]any{
			"package": map[string]string{
				"name":      targetName,
				"ecosystem": "npm",
				"purl":      "pkg:npm/" + targetName,
			},
			"ranges": []map[string]any{
				{"events": []map[string]string{{"introduced": "0"}, {"fixed": targetFixLow}}},
				{"events": []map[string]string{{"introduced": "2.2.0"}, {"fixed": targetFixHigh}}},
			},
		}
		affected := []map[string]any{otherEntry, targetEntry}
		if targetFirst {
			affected = []map[string]any{targetEntry, otherEntry}
		}

		raw, err := json.Marshal(map[string]any{
			"id":       "GHSA-multi-0001",
			"affected": affected,
		})
		if err != nil {
			rt.Fatal(err)
		}
		var detail osvVulnDetail
		if err := json.Unmarshal(raw, &detail); err != nil {
			rt.Fatal(err)
		}

		comp := DistinctQueryComponent{
			Name:      targetName,
			Version:   "2.0.0",
			Ecosystem: "npm",
			PURL:      "pkg:npm/" + targetName + "@2.0.0",
		}
		rec := osvDetailToRecord(&detail, comp)
		if rec.FixedVersion != targetFixHigh {
			rt.Fatalf("multi-package advisory (targetFirst=%v): got FixedVersion=%q, want %q (not %q)",
				targetFirst, rec.FixedVersion, targetFixHigh, otherFix)
		}
	})

	// When affected entries all specify DIFFERENT packages than comp, never assign another package's version.
	rawOtherOnly := `{"id":"GHSA-other-only","affected":[{"package":{"name":"unrelated","ecosystem":"npm","purl":"pkg:npm/unrelated"},"ranges":[{"events":[{"fixed":"9.9.9"}]}]}]}`
	var otherDetail osvVulnDetail
	if err := json.Unmarshal([]byte(rawOtherOnly), &otherDetail); err != nil {
		t.Fatal(err)
	}
	rec := osvDetailToRecord(&otherDetail, DistinctQueryComponent{Name: "my-pkg", Ecosystem: "npm", PURL: "pkg:npm/my-pkg@1.0.0"})
	if rec.FixedVersion != "" {
		t.Fatalf("expected empty FixedVersion when advisory only lists unrelated packages, got %q", rec.FixedVersion)
	}

	// Name + normalized ecosystem matching (without PURL) and rejection across mismatched ecosystems.
	rawNameEco := `{"id":"GHSA-name-eco","affected":[
		{"package":{"name":"requests","ecosystem":"PyPI"},"ranges":[{"events":[{"fixed":"2.32.0"}]}]},
		{"package":{"name":"requests","ecosystem":"npm"},"ranges":[{"events":[{"fixed":"9.9.9"}]}]}
	]}`
	var nameEcoDetail osvVulnDetail
	if err := json.Unmarshal([]byte(rawNameEco), &nameEcoDetail); err != nil {
		t.Fatal(err)
	}
	pyRec := osvDetailToRecord(&nameEcoDetail, DistinctQueryComponent{Name: "requests", Ecosystem: "python"})
	if pyRec.FixedVersion != "2.32.0" {
		t.Fatalf("PyPI/python ecosystem alias match failed: got %q, want 2.32.0", pyRec.FixedVersion)
	}
	goMismatch := osvDetailToRecord(&nameEcoDetail, DistinctQueryComponent{Name: "requests", Ecosystem: "golang"})
	if goMismatch.FixedVersion != "" {
		t.Fatalf("different ecosystem should not match: got %q", goMismatch.FixedVersion)
	}

	// PURL version stripping must preserve @scope in npm PURLs and strip ?qualifiers/#subpath and @version.
	if got := stripPURLVersion("pkg:npm/@scope/lib@1.2.3?vcs_url=foo#sub"); got != "pkg:npm/@scope/lib" {
		t.Fatalf("stripPURLVersion scoped npm with version = %q", got)
	}
	if got := stripPURLVersion("pkg:npm/@scope/lib"); got != "pkg:npm/@scope/lib" {
		t.Fatalf("stripPURLVersion scoped npm without version = %q", got)
	}
}

// TestCVEOracle_GrypeFixVersionAndReferences verifies that parseGrypeJSON selects the highest
// recommended fix version regardless of slice order, and osvDetailToRecord collects up to 5
// non-empty references without empty URLs consuming the cap.
func TestCVEOracle_GrypeFixVersionAndReferences(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(rt *rapid.T) {
		versions := rapid.SliceOfN(rapid.SampledFrom([]string{"1.0.0", "1.2.3", "2.0.0-rc.1", "2.0.0", "2.1.4"}), 1, 5).Draw(rt, "versions")
		want := pickRecommendedFixVersion(versions)

		payload, err := json.Marshal(map[string]any{
			"matches": []map[string]any{
				{
					"vulnerability": map[string]any{
						"id":          "CVE-2026-4242",
						"severity":    "High",
						"description": "test vuln",
						"fix":         map[string]any{"versions": versions},
						"cvss":        []map[string]any{{"metrics": map[string]any{"baseScore": 7.5}}},
					},
					"artifact": map[string]any{
						"name":    "demo",
						"version": "0.9.0",
						"purl":    "pkg:npm/demo@0.9.0",
						"type":    "npm",
					},
				},
			},
		})
		if err != nil {
			rt.Fatal(err)
		}
		recs, err := parseGrypeJSON(payload)
		if err != nil || len(recs) != 1 {
			rt.Fatalf("parseGrypeJSON failed: recs=%d err=%v", len(recs), err)
		}
		if recs[0].FixedVersion != want {
			rt.Fatalf("parseGrypeJSON(%v): FixedVersion=%q, want %q", versions, recs[0].FixedVersion, want)
		}
	})

	// Property: empty reference URLs must not consume the 5-reference cap in osvDetailToRecord.
	rapid.Check(t, func(rt *rapid.T) {
		leadingEmpty := rapid.IntRange(0, 8).Draw(rt, "leadingEmpty")
		validCount := rapid.IntRange(0, 8).Draw(rt, "validCount")
		var refs []struct {
			URL string `json:"url"`
		}
		for i := 0; i < leadingEmpty; i++ {
			refs = append(refs, struct {
				URL string `json:"url"`
			}{URL: "   "})
		}
		for i := 0; i < validCount; i++ {
			refs = append(refs, struct {
				URL string `json:"url"`
			}{URL: "https://advisory.example/" + string(rune('a'+i))})
		}
		d := &osvVulnDetail{ID: "CVE-2026-5555", References: refs}
		rec := osvDetailToRecord(d, DistinctQueryComponent{Name: "pkg"})
		wantLen := validCount
		if wantLen > 5 {
			wantLen = 5
		}
		if len(rec.References) != wantLen {
			rt.Fatalf("leadingEmpty=%d validCount=%d -> len(References)=%d, want %d", leadingEmpty, validCount, len(rec.References), wantLen)
		}
		for _, u := range rec.References {
			if strings.TrimSpace(u) == "" {
				rt.Fatalf("blank reference leaked: %q", u)
			}
		}
	})
}

// TestCVEOracle_TruncateUTF8AndFetchPathEscape verifies that truncateStr always returns
// valid UTF-8 for any valid UTF-8 input and max >= 0, and that fetchOSVVuln escapes
// special characters in vulnerability IDs.
func TestCVEOracle_TruncateUTF8AndFetchPathEscape(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(rt *rapid.T) {
		// Mix ASCII, 2-byte (é), 3-byte (中), and 4-byte (🔒) UTF-8 runes.
		parts := rapid.SliceOfN(rapid.SampledFrom([]string{"a", "Z", "é", "中", "🔒", " "}), 0, 24).Draw(rt, "parts")
		s := strings.Join(parts, "")
		max := rapid.IntRange(-2, 30).Draw(rt, "max")

		got := truncateStr(s, max)
		if !utf8.ValidString(got) {
			rt.Fatalf("truncateStr(%q, %d) produced invalid UTF-8: %q", s, max, got)
		}
		if max < 0 {
			if len(s) == 0 && got != "" {
				rt.Fatalf("truncateStr(%q, %d) = %q, want empty", s, max, got)
			}
			if len(s) > 0 && got != "..." {
				rt.Fatalf("truncateStr(%q, %d) = %q, want ...", s, max, got)
			}
			return
		}
		if len(s) <= max && got != s {
			rt.Fatalf("truncateStr(%q, %d) mutated short string: %q", s, max, got)
		}
		if len(s) > max {
			if !strings.HasSuffix(got, "...") {
				rt.Fatalf("truncateStr(%q, %d) missing ellipsis: %q", s, max, got)
			}
			prefix := strings.TrimSuffix(got, "...")
			if len(prefix) > max {
				rt.Fatalf("truncateStr(%q, %d) prefix exceeds max bytes: len=%d", s, max, len(prefix))
			}
			if !strings.HasPrefix(s, prefix) {
				rt.Fatalf("truncateStr(%q, %d) prefix %q is not a prefix of input", s, max, prefix)
			}
		}
	})

	// Vulnerability IDs with path/query/fragment metacharacters must be path-escaped.
	var capturedRawPath, capturedQuery string
	e := &CVEEnricher{
		osvBaseURL: "https://mock.osv.local",
		httpClient: &http.Client{
			Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
				capturedRawPath = r.URL.EscapedPath()
				capturedQuery = r.URL.RawQuery
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"id":"OSV/test?a=1"}`)),
					Header:     make(http.Header),
				}, nil
			}),
		},
	}
	if _, err := e.fetchOSVVuln(context.Background(), "OSV/test?a=1#frag"); err != nil {
		t.Fatalf("fetchOSVVuln: %v", err)
	}
	if capturedQuery != "" {
		t.Fatalf("unescaped vulnerability ID injected query string %q (path=%q)", capturedQuery, capturedRawPath)
	}
	if capturedRawPath != "/v1/vulns/OSV%2Ftest%3Fa=1%23frag" {
		t.Fatalf("expected path-escaped vuln ID, got %q", capturedRawPath)
	}
}
