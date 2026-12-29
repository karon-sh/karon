package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
	"pgregory.net/rapid"
)

// TestDialectOracle_RebindSQLCommentsQuotesAndPlaceholders verifies that rebindSQL(dialectPostgres, ...)
// rewrites ONLY active '?' bind parameters into sequential $1, $2, ... while never touching '?' or
// apostrophes inside:
//   - single-quoted string literals (with '' escapes)
//   - double-quoted SQL identifiers (with "" escapes)
//   - single-line comments (-- ... \n)
//   - block comments (/* ... */)
//   - PostgreSQL dollar-quoted strings ($$...$$ or $tag$...$tag$)
func TestDialectOracle_RebindSQLCommentsQuotesAndPlaceholders(t *testing.T) {
	t.Parallel()
	// Direct regression cases that previously corrupted Postgres queries:
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "line comment with apostrophe and question mark",
			in:   "-- don't touch this? really?\nSELECT * FROM apps WHERE id = ? AND team = ?",
			want: "-- don't touch this? really?\nSELECT * FROM apps WHERE id = $1 AND team = $2",
		},
		{
			name: "block comment with apostrophe and question mark",
			in:   "SELECT /* user's query? */ * FROM apps WHERE id = ? AND name = 'it''s ?'",
			want: "SELECT /* user's query? */ * FROM apps WHERE id = $1 AND name = 'it''s ?'",
		},
		{
			name: "double-quoted identifier with question mark and apostrophe",
			in:   `SELECT "is_active?", "user's""id" FROM apps WHERE id = ?`,
			want: `SELECT "is_active?", "user's""id" FROM apps WHERE id = $1`,
		},
		{
			name: "dollar-quoted string with question mark and apostrophe",
			in:   `SELECT $$what's ?$$, $tag$don't ?$tag$ FROM apps WHERE id = ? AND env = ?`,
			want: `SELECT $$what's ?$$, $tag$don't ?$tag$ FROM apps WHERE id = $1 AND env = $2`,
		},
		{
			name: "trailing line comment without newline",
			in:   "SELECT * FROM apps WHERE id = ? -- why?",
			want: "SELECT * FROM apps WHERE id = $1 -- why?",
		},
	}

	for _, tc := range cases {
		if got := rebindSQL(dialectPostgres, tc.in); got != tc.want {
			t.Fatalf("%s:\n got: %q\nwant: %q", tc.name, got, tc.want)
		}
		if got := rebindSQL(dialectSQLite, tc.in); got != tc.in {
			t.Fatalf("%s: SQLite dialect mutated query: %q", tc.name, got)
		}
	}

	// Property: compose random sequences of active '?' placeholders interleaved with protected
	// segments (string literals, double-quoted identifiers, -- comments, /* */ comments, $$...$$)
	// that themselves contain '?' and quotes; verify exact sequential $1..$N substitution and
	// byte-for-byte preservation of every protected segment.
	rapid.Check(t, func(rt *rapid.T) {
		nParts := rapid.IntRange(1, 14).Draw(rt, "nParts")
		var inParts, wantParts []string
		paramNum := 0

		for i := 0; i < nParts; i++ {
			kind := rapid.IntRange(0, 6).Draw(rt, "kind")
			switch kind {
			case 0: // active bind placeholder
				paramNum++
				inParts = append(inParts, " ? ")
				wantParts = append(wantParts, fmt.Sprintf(" $%d ", paramNum))
			case 1: // single-quoted literal with ? and ''
				seg := rapid.SampledFrom([]string{"'?'", "'what? ''really?'''", "'hello'"}).Draw(rt, "sq")
				inParts = append(inParts, " "+seg+" ")
				wantParts = append(wantParts, " "+seg+" ")
			case 2: // double-quoted identifier with ? and '
				seg := rapid.SampledFrom([]string{`"col?"`, `"user's_col"`, `"a""b?"`}).Draw(rt, "dq")
				inParts = append(inParts, " "+seg+" ")
				wantParts = append(wantParts, " "+seg+" ")
			case 3: // line comment with ' and ?
				seg := rapid.SampledFrom([]string{"-- don't ?\n", "-- note?\n", "-- a\"b'c?\n"}).Draw(rt, "lc")
				inParts = append(inParts, seg)
				wantParts = append(wantParts, seg)
			case 4: // block comment with ' and ?
				seg := rapid.SampledFrom([]string{"/* it's ? */", "/* ? ? */", "/* \"quoted\" ? */"}).Draw(rt, "bc")
				inParts = append(inParts, " "+seg+" ")
				wantParts = append(wantParts, " "+seg+" ")
			case 5: // dollar-quoted literal with ' and ?
				seg := rapid.SampledFrom([]string{"$$a'b?$$", "$q$it's ?$q$"}).Draw(rt, "dollar")
				inParts = append(inParts, " "+seg+" ")
				wantParts = append(wantParts, " "+seg+" ")
			case 6: // plain SQL token
				seg := rapid.SampledFrom([]string{"SELECT", "AND", "col =", "FROM apps"}).Draw(rt, "tok")
				inParts = append(inParts, " "+seg+" ")
				wantParts = append(wantParts, " "+seg+" ")
			}
		}

		inSQL := strings.Join(inParts, "")
		wantSQL := strings.Join(wantParts, "")
		gotSQL := rebindSQL(dialectPostgres, inSQL)
		if gotSQL != wantSQL {
			rt.Fatalf("rebindSQL mismatch:\n  in: %q\n got: %q\nwant: %q", inSQL, gotSQL, wantSQL)
		}
	})
}

// TestSBOMDiffOracle_GroupIdentityDeterminismAndConservation verifies SBOM drift diff invariants:
// 1. Components with the same Name in different Groups (e.g. Maven org.foo:core vs com.bar:core)
//    NEVER collide or produce phantom upgrades/losses.
// 2. Whitespace-only component names are ignored.
// 3. Conservation identity:
//      len(prev) == RemovedCount + UpgradedCount + UnchangedCount
//      len(curr) == AddedCount + UpgradedCount + UnchangedCount
// 4. Diff output ordering is 100% deterministic across repeated evaluations.
func TestSBOMDiffOracle_GroupIdentityDeterminismAndConservation(t *testing.T) {
	t.Parallel()
	// 1. Direct regression: two Maven artifacts sharing Name="core" in different Groups must not collide!
	bom1 := model.CycloneDXBOM{
		BOMFormat: "CycloneDX", SpecVersion: "1.5",
		Components: []model.CycloneDXComponent{
			{Type: "library", Group: "org.foo", Name: "core", Version: "1.0.0", PURL: "pkg:maven/org.foo/core@1.0.0", Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "maven"}}},
			{Type: "library", Group: "com.bar", Name: "core", Version: "2.0.0", PURL: "pkg:maven/com.bar/core@2.0.0", Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "maven"}}},
			{Type: "library", Name: "   ", Version: "0.0.1"},
		},
	}
	raw1, _ := json.Marshal(bom1)
	m1 := parseSBOMComponentMap(string(raw1), "app", false)
	if len(m1) != 2 {
		t.Fatalf("expected 2 distinct Maven components (org.foo:core and com.bar:core, ignoring blank name), got %d: %+v", len(m1), m1)
	}

	// 2. Property: conservation law & determinism across random two-snapshot SBOM transitions.
	ctx := context.Background()
	st, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	rapid.Check(t, func(rt *rapid.T) {
		for _, tbl := range []string{"snapshots", "components", "apps", "hosts", "change_events"} {
			if _, err := st.exec(ctx, "DELETE FROM "+tbl); err != nil {
				rt.Fatal(err)
			}
		}

		type compSpec struct {
			eco, group, name string
		}
		universe := []compSpec{
			{"maven", "org.foo", "core"},
			{"maven", "com.bar", "core"},
			{"npm", "@scope-a", "utils"},
			{"npm", "@scope-b", "utils"},
			{"npm", "", "lodash"},
			{"pypi", "", "requests"},
		}
		versions := []string{"1.0.0", "1.1.0", "2.0.0"}

		buildComps := func(tag string) ([]model.CycloneDXComponent, map[compSpec]string) {
			var out []model.CycloneDXComponent
			truth := map[compSpec]string{}
			for _, u := range universe {
				if !rapid.Bool().Draw(rt, tag+"_inc_"+u.group+u.name) {
					continue
				}
				ver := rapid.SampledFrom(versions).Draw(rt, tag+"_ver_"+u.group+u.name)
				truth[u] = ver
				purl := "pkg:" + u.eco + "/"
				if u.group != "" {
					purl += u.group + "/"
				}
				purl += u.name + "@" + ver
				out = append(out, model.CycloneDXComponent{
					Type:       "library",
					Group:      u.group,
					Name:       u.name,
					Version:    ver,
					PURL:       purl,
					Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: u.eco}},
				})
			}
			return out, truth
		}

		c1, t1 := buildComps("s1")
		c2, t2 := buildComps("s2")

		appID, err := st.IngestSnapshot(ctx, &model.Snapshot{
			AgentID:     "ag-diff",
			CollectedAt: time.Now().UTC().Add(-time.Hour),
			App:         model.AppMeta{Name: "diff-app", Environment: "prod", Team: "core"},
			Host:        model.HostInfo{Hostname: "h-1", MachineID: "m-1", OS: "linux"},
			SBOM:        model.CycloneDXBOM{BOMFormat: "CycloneDX", SpecVersion: "1.5", Components: c1},
		})
		if err != nil {
			rt.Fatal(err)
		}
		if _, err := st.IngestSnapshot(ctx, &model.Snapshot{
			AgentID:     "ag-diff",
			CollectedAt: time.Now().UTC(),
			App:         model.AppMeta{Name: "diff-app", Environment: "prod", Team: "core"},
			Host:        model.HostInfo{Hostname: "h-1", MachineID: "m-1", OS: "linux"},
			SBOM:        model.CycloneDXBOM{BOMFormat: "CycloneDX", SpecVersion: "1.5", Components: c2},
		}); err != nil {
			rt.Fatal(err)
		}

		d1, err := st.GetAppSBOMDiff(ctx, appID)
		if err != nil {
			rt.Fatal(err)
		}
		d2, err := st.GetAppSBOMDiff(ctx, appID)
		if err != nil {
			rt.Fatal(err)
		}

		// Conservation equations against ground truth maps:
		wantAdded, wantRemoved, wantUpgraded, wantUnchanged := 0, 0, 0, 0
		for k, v2 := range t2 {
			if v1, ok := t1[k]; !ok {
				wantAdded++
			} else if v1 != v2 {
				wantUpgraded++
			} else {
				wantUnchanged++
			}
		}
		for k := range t1 {
			if _, ok := t2[k]; !ok {
				wantRemoved++
			}
		}
		if d1.AddedCount != wantAdded || d1.RemovedCount != wantRemoved || d1.UpgradedCount != wantUpgraded || d1.UnchangedCount != wantUnchanged {
			rt.Fatalf("diff mismatch: got (+%d -%d ~%d =%d), want (+%d -%d ~%d =%d)",
				d1.AddedCount, d1.RemovedCount, d1.UpgradedCount, d1.UnchangedCount,
				wantAdded, wantRemoved, wantUpgraded, wantUnchanged)
		}

		// Determinism check across repeated runs:
		b1, _ := json.Marshal(d1)
		b2, _ := json.Marshal(d2)
		if string(b1) != string(b2) {
			rt.Fatalf("non-deterministic GetAppSBOMDiff output:\n%s\nvs\n%s", string(b1), string(b2))
		}
	})
}
