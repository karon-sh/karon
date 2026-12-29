package server

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
	"pgregory.net/rapid"
)

func seedMultiTeamRBACEstate(t *testing.T, store *Store, teams []string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()

	// Create 2 apps per team, with some shared hosts and some dedicated hosts, plus shared and team-specific CVEs.
	for i, team := range teams {
		for j := 0; j < 2; j++ {
			appName := fmt.Sprintf("%s-svc-%d", team, j)
			// Dedicated host for j==0, shared host between adjacent teams for j==1
			hostID := fmt.Sprintf("host-%s-ded", team)
			if j == 1 {
				hostID = fmt.Sprintf("host-shared-%d", i/2)
			}
			sharedPURL := "pkg:npm/shared-lib@1.0.0"
			teamPURL := fmt.Sprintf("pkg:npm/lib-%s@2.0.0", team)
			snap := &model.Snapshot{
				SchemaVersion: "1.0",
				AgentID:       "ag-" + appName,
				CollectedAt:   now,
				App:           model.AppMeta{Name: appName, Environment: "prod", Team: team, Criticality: "tier-1"},
				Host:          model.HostInfo{Hostname: hostID, MachineID: hostID, OS: "linux", Platform: "vm"},
				Processes: []model.ProcessInfo{{
					PID:            int32(1000 + i*10 + j),
					AppName:        appName,
					Name:           "node",
					Runtime:        "nodejs",
					RuntimeVersion: "20.11.0",
					ServedDir:      "/srv/" + appName,
					Exposure:       "network",
					ListeningPorts: []uint32{8080},
				}},
				SBOM: model.CycloneDXBOM{
					BOMFormat:   "CycloneDX",
					SpecVersion: "1.5",
					Components: []model.CycloneDXComponent{
						{
							Type: "library", Name: "shared-lib", Version: "1.0.0", PURL: sharedPURL,
							Properties: []model.CycloneDXProperty{
								{Name: "karon:ecosystem", Value: "npm"},
								{Name: "karon:source_dir", Value: "/srv/" + appName},
							},
						},
						{
							Type: "library", Name: "lib-" + team, Version: "2.0.0", PURL: teamPURL,
							Properties: []model.CycloneDXProperty{
								{Name: "karon:ecosystem", Value: "npm"},
								{Name: "karon:source_dir", Value: "/srv/" + appName},
							},
						},
					},
				},
			}
			if _, err := store.IngestSnapshot(ctx, snap); err != nil {
				t.Fatalf("IngestSnapshot(%s): %v", appName, err)
			}
		}

		// Team-specific CVE
		if err := store.UpsertVulnerability(ctx, model.VulnerabilityRecord{
			ID:               fmt.Sprintf("CVE-2026-%04d", i+1),
			Severity:         "HIGH",
			CVSSScore:        7.5,
			PURL:             fmt.Sprintf("pkg:npm/lib-%s@2.0.0", team),
			Ecosystem:        "npm",
			PackageName:      "lib-" + team,
			InstalledVersion: "2.0.0",
			FixedVersion:     "2.0.1",
		}); err != nil {
			t.Fatalf("UpsertVulnerability(team): %v", err)
		}
	}

	// Shared CVE affecting all teams
	if err := store.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID:               "CVE-2026-9999",
		Severity:         "CRITICAL",
		CVSSScore:        9.8,
		IsKEV:            true,
		PURL:             "pkg:npm/shared-lib@1.0.0",
		Ecosystem:        "npm",
		PackageName:      "shared-lib",
		InstalledVersion: "1.0.0",
		FixedVersion:     "1.1.0",
	}); err != nil {
		t.Fatalf("UpsertVulnerability(shared): %v", err)
	}

	// Add a VEX statement for team-0 only (must never leak to other teams!)
	if _, err := store.UpsertVEXStatement(ctx, VEXStatement{
		CVEID:         "CVE-2026-9999",
		AppID:         teams[0] + "-svc-0::prod",
		Status:        "not_affected",
		Justification: "inline_mitigations_already_exist",
		Author:        "sec@" + teams[0],
	}); err != nil {
		t.Fatalf("UpsertVEXStatement: %v", err)
	}
}

func unionTeams(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range append(append([]string{}, a...), b...) {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

func subsetOf(sub, sup map[string]bool) bool {
	for k := range sub {
		if !sup[k] {
			return false
		}
	}
	return true
}

func TestRBACScoping_AlgebraicMonotonicityAndZeroLeakagePBT(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	teams := []string{"payments", "checkout", "core", "platform"}
	seedMultiTeamRBACEstate(t, store, teams)

	ctx := context.Background()
	globalAcc := AccessContext{Role: "admin", CanAdmin: true, CanWriteVEX: true, RBACEnabled: true}

	globalOv, err := store.GetOverviewForAccess(ctx, globalAcc)
	if err != nil {
		t.Fatalf("global Overview: %v", err)
	}
	globalApps, err := store.ListApps(ctx, "", "", "")
	if err != nil {
		t.Fatalf("global ListApps: %v", err)
	}
	globalHosts, err := store.ListHosts(ctx, "")
	if err != nil {
		t.Fatalf("global ListHosts: %v", err)
	}
	globalVulns, err := store.ListVulnerabilities(ctx, "", "", "")
	if err != nil {
		t.Fatalf("global ListVulnerabilities: %v", err)
	}

	globalAppSet := map[string]bool{}
	for _, a := range globalApps {
		globalAppSet[a.ID] = true
	}
	globalHostSet := map[string]bool{}
	for _, h := range globalHosts {
		globalHostSet[h.ID] = true
	}
	globalVulnTargets := map[string]bool{}
	for _, v := range globalVulns {
		for _, br := range v.BlastRadius {
			globalVulnTargets[v.ID+"|"+br.AppID+"|"+br.HostID] = true
		}
	}

	drawNonEmptyTeamSubset := func(rt *rapid.T, label string) []string {
		var sub []string
		for _, tm := range teams {
			if rapid.Bool().Draw(rt, label+"_"+tm) {
				sub = append(sub, tm)
			}
		}
		if len(sub) == 0 {
			sub = []string{rapid.SampledFrom(teams).Draw(rt, label+"_fallback")}
		}
		return sub
	}

	ovCache := map[string]*OverviewResponse{}
	hostsCache := map[string][]HostSummary{}
	cacheKey := func(ts []string) string {
		cp := append([]string{}, ts...)
		// canonicalize
		for i := 0; i < len(cp); i++ {
			for j := i + 1; j < len(cp); j++ {
				if cp[j] < cp[i] {
					cp[i], cp[j] = cp[j], cp[i]
				}
			}
		}
		return strings.Join(cp, ",")
	}
	getOverview := func(ts []string, acc AccessContext) (*OverviewResponse, error) {
		k := cacheKey(ts)
		if v, ok := ovCache[k]; ok {
			return v, nil
		}
		v, err := store.GetOverviewForAccess(ctx, acc)
		if err == nil {
			ovCache[k] = v
		}
		return v, err
	}
	getHosts := func(ts []string, acc AccessContext) ([]HostSummary, error) {
		k := cacheKey(ts)
		if v, ok := hostsCache[k]; ok {
			return v, nil
		}
		v, err := store.FilterHostsForAccess(ctx, globalHosts, acc)
		if err == nil {
			hostsCache[k] = v
		}
		return v, err
	}

	rapid.Check(t, func(rt *rapid.T) {
		teamA := drawNonEmptyTeamSubset(rt, "A")
		teamB := drawNonEmptyTeamSubset(rt, "B")
		teamAB := unionTeams(teamA, teamB)

		accA := buildAccessContext("team_member", teamA, true, false)
		accAB := buildAccessContext("team_member", teamAB, true, false)

		// 1. Overview monotonicity: A <= A∪B <= Global
		ovA, err := getOverview(teamA, accA)
		if err != nil {
			rt.Fatalf("GetOverviewForAccess(A): %v", err)
		}
		ovAB, err := getOverview(teamAB, accAB)
		if err != nil {
			rt.Fatalf("GetOverviewForAccess(A∪B): %v", err)
		}
		if ovA.TotalApps > ovAB.TotalApps || ovAB.TotalApps > globalOv.TotalApps {
			rt.Fatalf("Overview TotalApps monotonicity violated: A=%d A∪B=%d Global=%d", ovA.TotalApps, ovAB.TotalApps, globalOv.TotalApps)
		}
		if ovA.TotalHosts > ovAB.TotalHosts || ovAB.TotalHosts > globalOv.TotalHosts {
			rt.Fatalf("Overview TotalHosts monotonicity violated: A=%d A∪B=%d Global=%d", ovA.TotalHosts, ovAB.TotalHosts, globalOv.TotalHosts)
		}
		if ovA.TotalProcesses > ovAB.TotalProcesses || ovAB.TotalProcesses > globalOv.TotalProcesses {
			rt.Fatalf("Overview TotalProcesses monotonicity violated: A=%d A∪B=%d Global=%d", ovA.TotalProcesses, ovAB.TotalProcesses, globalOv.TotalProcesses)
		}
		if ovA.TotalComponents > ovAB.TotalComponents || ovAB.TotalComponents > globalOv.TotalComponents {
			rt.Fatalf("Overview TotalComponents monotonicity violated: A=%d A∪B=%d Global=%d", ovA.TotalComponents, ovAB.TotalComponents, globalOv.TotalComponents)
		}

		// 2. Apps subset law & zero cross-team leak
		appSetA := map[string]bool{}
		for _, a := range globalApps {
			if accA.CanAccessTeam(a.Team) {
				appSetA[a.ID] = true
			}
		}
		appSetAB := map[string]bool{}
		for _, a := range globalApps {
			if accAB.CanAccessTeam(a.Team) {
				appSetAB[a.ID] = true
			}
		}
		if !subsetOf(appSetA, appSetAB) || !subsetOf(appSetAB, globalAppSet) {
			rt.Fatalf("Apps subset law violated: A=%v A∪B=%v", appSetA, appSetAB)
		}
		if len(appSetA) != ovA.TotalApps || len(appSetAB) != ovAB.TotalApps {
			rt.Fatalf("Overview TotalApps diverged from visible Apps set")
		}

		// 3. Hosts subset law: Visible(A) ⊆ Visible(A∪B) ⊆ Global
		hostsA, err := getHosts(teamA, accA)
		if err != nil {
			rt.Fatal(err)
		}
		hostsAB, err := getHosts(teamAB, accAB)
		if err != nil {
			rt.Fatal(err)
		}
		hostSetA := map[string]bool{}
		for _, h := range hostsA {
			hostSetA[h.ID] = true
		}
		hostSetAB := map[string]bool{}
		for _, h := range hostsAB {
			hostSetAB[h.ID] = true
		}
		if !subsetOf(hostSetA, hostSetAB) || !subsetOf(hostSetAB, globalHostSet) {
			rt.Fatalf("Hosts subset law violated: A=%v A∪B=%v", hostSetA, hostSetAB)
		}

		// 4. Vulnerabilities subset law & ZERO blast-radius team leakage
		vulnsA := FilterVulnerabilitiesForAccess(globalVulns, accA)
		vulnsAB := FilterVulnerabilitiesForAccess(globalVulns, accAB)

		targetsA := map[string]bool{}
		for _, v := range vulnsA {
			for _, br := range v.BlastRadius {
				if !accA.CanAccessTeam(br.Team) {
					rt.Fatalf("BLAST-RADIUS TEAM LEAK in A=%v: vuln %s leaked team %q", teamA, v.ID, br.Team)
				}
				targetsA[v.ID+"|"+br.AppID+"|"+br.HostID] = true
			}
			// Zero cross-team VEX leakage when payments is not in teamA
			if v.ID == "CVE-2026-9999" && !accA.CanAccessTeam("payments") && (v.VEXStatus != "" || v.VEXJustification != "" || v.IsSuppressed) {
				rt.Fatalf("CROSS-TEAM VEX LEAK in A=%v: got vex=(%q,%q,suppressed=%v)", teamA, v.VEXStatus, v.VEXJustification, v.IsSuppressed)
			}
		}
		targetsAB := map[string]bool{}
		for _, v := range vulnsAB {
			for _, br := range v.BlastRadius {
				if !accAB.CanAccessTeam(br.Team) {
					rt.Fatalf("BLAST-RADIUS TEAM LEAK in A∪B=%v: vuln %s leaked team %q", teamAB, v.ID, br.Team)
				}
				targetsAB[v.ID+"|"+br.AppID+"|"+br.HostID] = true
			}
		}
		if !subsetOf(targetsA, targetsAB) || !subsetOf(targetsAB, globalVulnTargets) {
			rt.Fatalf("Vulnerabilities subset law violated: |A|=%d |A∪B|=%d |Global|=%d", len(targetsA), len(targetsAB), len(globalVulnTargets))
		}
	})
}

func TestRebindSQL_UnboundedGenerativePBT(t *testing.T) {
	t.Parallel()

	// Regression: PostgreSQL E'...' escape strings with \' and ? must NOT leak '?' as a bind parameter!
	eCase := `SELECT * FROM apps WHERE note = E'don\'t touch ? or \\\' ?' AND id = ? AND team = ?`
	eWant := `SELECT * FROM apps WHERE note = E'don\'t touch ? or \\\' ?' AND id = $1 AND team = $2`
	if got := rebindSQL(dialectPostgres, eCase); got != eWant {
		t.Fatalf("E'...' escape string mismatch:\n got: %q\nwant: %q", got, eWant)
	}

	// Property 1: Unbounded arbitrary UTF-8 strings NEVER panic; SQLite is always exact identity;
	// if input contains no '?', Postgres output is identical to input.
	rapid.Check(t, func(rt *rapid.T) {
		raw := rapid.String().Draw(rt, "rawSQL")
		if got := rebindSQL(dialectSQLite, raw); got != raw {
			rt.Fatalf("SQLite dialect mutated query %q -> %q", raw, got)
		}
		pg := rebindSQL(dialectPostgres, raw)
		if !strings.ContainsRune(raw, '?') && pg != raw {
			rt.Fatalf("Postgres dialect mutated query without '?': %q -> %q", raw, pg)
		}
	})

	// Property 2: Unbounded generative SQL AST with arbitrary protected literals/comments
	// (single-quoted with '' escapes, E'...' with \' escapes, double-quoted identifiers with "" escapes,
	//  -- line comments, nested /* /* */ */ block comments, $tag$...$tag$ dollar-quoted strings)
	// interleaved with active '?' placeholders -> exact byte preservation of every protected segment
	// and strict monotonic $1, $2, ..., $N numbering!
	rapid.Check(t, func(rt *rapid.T) {
		nSegs := rapid.IntRange(1, 20).Draw(rt, "nSegs")
		var inParts, wantParts []string
		activeCount := 0

		for i := 0; i < nSegs; i++ {
			kind := rapid.IntRange(0, 7).Draw(rt, fmt.Sprintf("kind_%d", i))
			switch kind {
			case 0: // Active '?' bind parameter
				activeCount++
				inParts = append(inParts, " ? ")
				wantParts = append(wantParts, fmt.Sprintf(" $%d ", activeCount))
			case 1: // Unbounded single-quoted string with escaped '' and arbitrary '?' / comments
				body := rapid.StringMatching(`[a-zA-Z0-9 ?\-\*/\$\t]{0,20}`).Draw(rt, fmt.Sprintf("sq_%d", i))
				body = strings.ReplaceAll(body, "'", "''")
				// Inject optional escaped '' and '?'
				if rapid.Bool().Draw(rt, fmt.Sprintf("sqEsc_%d", i)) {
					body += "''?''"
				}
				lit := "'" + body + "'"
				inParts = append(inParts, " "+lit+" ")
				wantParts = append(wantParts, " "+lit+" ")
			case 2: // PostgreSQL E'...' escape string with \' and \\ and '?'
				body := rapid.StringMatching(`[a-zA-Z0-9 ?\-]{0,15}`).Draw(rt, fmt.Sprintf("esq_%d", i))
				lit := "E'" + body + `\'?\\` + "'"
				inParts = append(inParts, " "+lit+" ")
				wantParts = append(wantParts, " "+lit+" ")
			case 3: // Double-quoted SQL identifier with "" escapes and '?'
				body := rapid.StringMatching(`[a-zA-Z0-9_ ?']{0,15}`).Draw(rt, fmt.Sprintf("dq_%d", i))
				lit := `"` + body + `""?` + `"`
				inParts = append(inParts, " "+lit+" ")
				wantParts = append(wantParts, " "+lit+" ")
			case 4: // -- single-line comment terminated by \n containing arbitrary '?' and quotes
				body := rapid.StringMatching(`[a-zA-Z0-9 ?'"\*/\$]{0,20}`).Draw(rt, fmt.Sprintf("lc_%d", i))
				lit := "-- " + body + "\n"
				inParts = append(inParts, lit)
				wantParts = append(wantParts, lit)
			case 5: // Nested /* ... /* ... */ ... */ block comment containing '?' and quotes
				inner := rapid.StringMatching(`[a-zA-Z0-9 ?'"]{0,12}`).Draw(rt, fmt.Sprintf("bc_%d", i))
				lit := "/* " + inner + " /* nested ? ' */ ? */"
				inParts = append(inParts, " "+lit+" ")
				wantParts = append(wantParts, " "+lit+" ")
			case 6: // Dollar-quoted string ($tag$...$tag$) with '?' and quotes
				tagName := rapid.StringMatching(`[a-z_][a-z0-9_]{0,5}`).Draw(rt, fmt.Sprintf("dtag_%d", i))
				tag := "$" + tagName + "$"
				body := rapid.StringMatching(`[a-zA-Z0-9 ?'"]{0,15}`).Draw(rt, fmt.Sprintf("dbody_%d", i))
				lit := tag + body + "?" + tag
				inParts = append(inParts, " "+lit+" ")
				wantParts = append(wantParts, " "+lit+" ")
			case 7: // Plain SQL keyword/identifier without '?' or '$'
				tok := rapid.StringMatching(`(SELECT|FROM|WHERE|AND|OR|col_[a-z]{1,4}\s*=)`).Draw(rt, fmt.Sprintf("tok_%d", i))
				inParts = append(inParts, " "+tok+" ")
				wantParts = append(wantParts, " "+tok+" ")
			}
		}

		inSQL := strings.Join(inParts, "")
		wantSQL := strings.Join(wantParts, "")
		gotSQL := rebindSQL(dialectPostgres, inSQL)
		if gotSQL != wantSQL {
			rt.Fatalf("rebindSQL mismatch:\n  in: %q\n got: %q\nwant: %q", inSQL, gotSQL, wantSQL)
		}

		// Verify strict monotonic ordering of emitted active placeholders $1 < $2 < ... < $N
		if activeCount > 0 {
			searchFrom := 0
			for k := 1; k <= activeCount; k++ {
				needle := fmt.Sprintf(" $%d ", k)
				pos := strings.Index(gotSQL[searchFrom:], needle)
				if pos < 0 {
					rt.Fatalf("missing monotonic placeholder %q after offset %d in %q", needle, searchFrom, gotSQL)
				}
				searchFrom += pos + len(needle)
			}
			if strings.Contains(gotSQL, fmt.Sprintf(" $%d ", activeCount+1)) {
				rt.Fatalf("unexpected extra placeholder $%d in %q", activeCount+1, gotSQL)
			}
		}
	})
}
