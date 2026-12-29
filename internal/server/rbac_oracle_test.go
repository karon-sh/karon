package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	"pgregory.net/rapid"
)

/*
Oracle: RBAC resolution & team-scoped vulnerability filtering

Owns:
  - RBACEngine.Resolve (internal/server/rbac.go)
  - AccessContext.IsTeamScoped, AccessContext.CanAccessTeam (internal/server/rbac.go)
  - LoadRBACStrict, LoadRBAC (internal/server/rbac.go)
  - FilterVulnerabilitiesForAccess (internal/server/rbac_scope.go)

Laws:
  L1 (SSO ignores demo overrides — rbac.go:94, rbac_complete_test.go:262):
     For every RBAC config, verified SessionUser, and any X-Karon-Demo-Role header or
     ?demo_role= query parameter, Resolve(r, user, true) returns the exact same
     AccessContext as a request with no demo override, with IsDemoOverride == false.

  L2 (Anonymous fails closed — rbac.go:40, rbac.go:96-98):
     For every RBAC config and request, Resolve(r, nil, true) returns Role == "anonymous",
     CanAdmin == false, CanWriteVEX == false, and CanAccessTeam(team) == false for every team.

  L3 (SSO rule precedence, normalization & capability invariants — rbac.go:29-30, 102-114):
     For every enabled YAML RBAC config and verified user, email rules beat domain rules
     which beat default_role (case- and whitespace-insensitive on both rule and user fields);
     first matching rule within each tier wins; role capabilities strictly satisfy
     CanAdmin <=> Role == "admin" and CanWriteVEX <=> Role in {"admin", "team_member"}.

  L4 (Demo role preview — rbac.go:117-132):
     For every request with ssoEnabled == false, X-Karon-Demo-Role takes precedence over
     ?demo_role=; "security_auditor" resolves to read-only auditor (IsDemoOverride == true),
     "team:<non-empty>" resolves to team_member scoped to trimmed team (IsDemoOverride == true),
     and "admin" or empty resolves to admin (IsDemoOverride == false).

  L5 (Team-scoped vulnerability filtering, suppression & no cross-team VEX leak —
      rbac_scope.go:97, 141; vex.go:27-33; db.go:1824):
     For every VulnerabilitySummary list and team-scoped AccessContext,
     FilterVulnerabilitiesForAccess keeps only BlastRadius targets where
     acc.CanAccessTeam(br.Team) is true, drops CVEs with zero kept targets, recomputes
     AffectedApps, AffectedHosts, Reachability, and ConfirmedLoaded strictly from kept
     targets, sets IsSuppressed == true iff every kept target has a status where
     VEXStatement.IsSuppressing() is true (not_affected or risk_accepted), and never
     exposes another team's VEXStatus, VEXJustification, or VEXExpiresAt.

Limits (open design choices, left unchanged):
  - team_member with empty AllowedTeams (teams: []) currently has IsTeamScoped() == false.
  - Unrecognized non-empty X-Karon-Demo-Role values in demo mode fall back to admin.
*/

// --- Reference Model (simple, independent of production helpers) ---

func modelNormRole(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "admin":
		return "admin"
	case "team_member":
		return "team_member"
	default:
		return "security_auditor"
	}
}

func modelBuildCtx(role string, teams []string, enabled, demoOverride bool) AccessContext {
	r := modelNormRole(role)
	switch r {
	case "admin":
		return AccessContext{Role: "admin", CanAdmin: true, CanWriteVEX: true, RBACEnabled: enabled, IsDemoOverride: demoOverride}
	case "team_member":
		return AccessContext{Role: "team_member", AllowedTeams: teams, CanAdmin: false, CanWriteVEX: true, RBACEnabled: enabled, IsDemoOverride: demoOverride}
	default:
		return AccessContext{Role: "security_auditor", AllowedTeams: teams, CanAdmin: false, CanWriteVEX: false, RBACEnabled: enabled, IsDemoOverride: demoOverride}
	}
}

func modelResolveSSO(cfg RBACConfig, enabled bool, user *SessionUser) AccessContext {
	if user == nil {
		return AccessContext{Role: "anonymous", CanAdmin: false, CanWriteVEX: false, RBACEnabled: enabled}
	}
	if !enabled {
		return AccessContext{Role: "admin", CanAdmin: true, CanWriteVEX: true, RBACEnabled: false}
	}
	email := strings.ToLower(strings.TrimSpace(user.Email))
	dom := strings.ToLower(strings.TrimSpace(user.Domain))
	for _, r := range cfg.Rules {
		if re := strings.ToLower(strings.TrimSpace(r.Email)); re != "" && re == email {
			return modelBuildCtx(r.Role, r.Teams, true, false)
		}
	}
	for _, r := range cfg.Rules {
		if rd := strings.ToLower(strings.TrimSpace(r.Domain)); rd != "" && rd == dom {
			return modelBuildCtx(r.Role, r.Teams, true, false)
		}
	}
	return modelBuildCtx(cfg.DefaultRole, nil, true, false)
}

func modelCanAccessTeam(acc AccessContext, team string) bool {
	if strings.EqualFold(strings.TrimSpace(acc.Role), "anonymous") {
		return false
	}
	if len(acc.AllowedTeams) == 0 {
		return true
	}
	want := strings.ToLower(strings.TrimSpace(team))
	for _, t := range acc.AllowedTeams {
		if strings.ToLower(strings.TrimSpace(t)) == want {
			return true
		}
	}
	return false
}

// --- Generators ---

func genTeam(t *rapid.T, label string) string {
	return rapid.SampledFrom([]string{"payments", "fulfilment-eng", "supply-chain", "core-infra", "Payments", " payments "}).Draw(t, label)
}

func genEmail(t *rapid.T, label string) string {
	return rapid.SampledFrom([]string{
		"alice@example.org",
		"bob@example.org",
		"carol@corp.io",
		"ALICE@EXAMPLE.ORG",
		" alice@example.org ",
		"",
	}).Draw(t, label)
}

func genDomain(t *rapid.T, label string) string {
	return rapid.SampledFrom([]string{
		"example.org",
		"corp.io",
		"EXAMPLE.ORG",
		" example.org ",
		"",
	}).Draw(t, label)
}

func genRoleName(t *rapid.T, label string) string {
	return rapid.SampledFrom([]string{"admin", "team_member", "security_auditor", "ADMIN", " team_member ", "unknown", ""}).Draw(t, label)
}

func genRBACConfig(t *rapid.T) RBACConfig {
	n := rapid.IntRange(0, 5).Draw(t, "numRules")
	rules := make([]RBACRule, n)
	for i := 0; i < n; i++ {
		kind := rapid.IntRange(0, 2).Draw(t, "ruleKind")
		var email, domain string
		if kind == 0 || kind == 2 {
			email = genEmail(t, "ruleEmail")
		}
		if kind == 1 || kind == 2 {
			domain = genDomain(t, "ruleDomain")
		}
		teamCount := rapid.IntRange(0, 3).Draw(t, "teamCount")
		var teams []string
		for j := 0; j < teamCount; j++ {
			teams = append(teams, genTeam(t, "ruleTeam"))
		}
		rules[i] = RBACRule{
			Email:  email,
			Domain: domain,
			Role:   genRoleName(t, "ruleRole"),
			Teams:  teams,
		}
	}
	return RBACConfig{
		DefaultRole: genRoleName(t, "defaultRole"),
		Rules:       rules,
	}
}

func genDemoRoleHeader(t *rapid.T, label string) string {
	return rapid.SampledFrom([]string{
		"",
		"admin",
		"ADMIN",
		"security_auditor",
		"SECURITY_AUDITOR",
		"team:payments",
		"TEAM:fulfilment-eng",
		"team: payments ",
		"team:",
		"team:   ",
		"unknown",
	}).Draw(t, label)
}

// --- Oracle Properties ---

func TestOracleRBAC_SSOResolutionAndAnonymous(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		cfg := genRBACConfig(t)
		enabled := rapid.Bool().Draw(t, "enabled")
		nilEngine := !enabled && rapid.Bool().Draw(t, "nilEngine")

		var eng *RBACEngine
		if !nilEngine {
			eng = &RBACEngine{enabled: enabled, cfg: cfg}
		}

		// Build request with arbitrary demo override headers/query params (L1: must be ignored in SSO mode)
		hdr := genDemoRoleHeader(t, "headerDemo")
		qry := genDemoRoleHeader(t, "queryDemo")
		target := "/api/v1/apps"
		if qry != "" {
			target += "?demo_role=" + url.QueryEscape(qry)
		}
		req := httptest.NewRequest(http.MethodGet, target, nil)
		if hdr != "" {
			req.Header.Set("X-Karon-Demo-Role", hdr)
		}
		cleanReq := httptest.NewRequest(http.MethodGet, "/api/v1/apps", nil)

		isAnon := rapid.Bool().Draw(t, "isAnon")
		var user *SessionUser
		if !isAnon {
			user = &SessionUser{
				Email:  genEmail(t, "userEmail"),
				Domain: genDomain(t, "userDomain"),
			}
		}

		got := eng.Resolve(req, user, true)
		gotClean := eng.Resolve(cleanReq, user, true)
		want := modelResolveSSO(cfg, enabled, user)

		// L1: Demo headers/query never affect SSO resolution
		if got.Role != gotClean.Role || got.CanAdmin != gotClean.CanAdmin ||
			got.CanWriteVEX != gotClean.CanWriteVEX || got.IsDemoOverride != false ||
			!slices.Equal(got.AllowedTeams, gotClean.AllowedTeams) {
			t.Fatalf("L1 violated: SSO differed with demo headers (hdr=%q qry=%q): got=%+v clean=%+v", hdr, qry, got, gotClean)
		}

		// L2 & L3: Match independent model
		if got.Role != want.Role || got.CanAdmin != want.CanAdmin ||
			got.CanWriteVEX != want.CanWriteVEX || got.RBACEnabled != want.RBACEnabled ||
			!slices.Equal(got.AllowedTeams, want.AllowedTeams) {
			t.Fatalf("L2/L3 violated: cfg=%+v enabled=%v user=%+v got=%+v want=%+v", cfg, enabled, user, got, want)
		}

		// L3 capability invariants
		if got.CanAdmin != (got.Role == "admin") {
			t.Fatalf("L3 capability invariant violated: CanAdmin=%v for Role=%q", got.CanAdmin, got.Role)
		}
		wantWrite := got.Role == "admin" || got.Role == "team_member"
		if got.CanWriteVEX != wantWrite {
			t.Fatalf("L3 capability invariant violated: CanWriteVEX=%v for Role=%q", got.CanWriteVEX, got.Role)
		}

		// L2 & CanAccessTeam check across multiple probe teams
		probeTeam := genTeam(t, "probeTeam")
		if got.CanAccessTeam(probeTeam) != modelCanAccessTeam(got, probeTeam) {
			t.Fatalf("L2/CanAccessTeam violated: acc=%+v team=%q got=%v want=%v",
				got, probeTeam, got.CanAccessTeam(probeTeam), modelCanAccessTeam(got, probeTeam))
		}
	})
}

func TestOracleRBAC_DemoModeAndYAMLLoading(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		enabled := rapid.Bool().Draw(t, "enabled")
		var eng *RBACEngine
		if enabled {
			eng = &RBACEngine{enabled: true, cfg: RBACConfig{DefaultRole: "security_auditor"}}
		} else {
			eng = &RBACEngine{enabled: false, cfg: RBACConfig{DefaultRole: "security_auditor"}}
		}

		hdr := genDemoRoleHeader(t, "hdr")
		qry := genDemoRoleHeader(t, "qry")
		target := "/api/v1/apps"
		if qry != "" {
			target += "?demo_role=" + url.QueryEscape(qry)
		}
		req := httptest.NewRequest(http.MethodGet, target, nil)
		if hdr != "" {
			req.Header.Set("X-Karon-Demo-Role", hdr)
		}

		got := eng.Resolve(req, nil, false)

		effective := strings.TrimSpace(hdr)
		if effective == "" {
			effective = strings.TrimSpace(qry)
		}
		switch {
		case strings.EqualFold(effective, "security_auditor"):
			if got.Role != "security_auditor" || got.CanAdmin || got.CanWriteVEX || !got.IsDemoOverride || !got.RBACEnabled {
				t.Fatalf("L4 violated for security_auditor (hdr=%q qry=%q): %+v", hdr, qry, got)
			}
		case strings.HasPrefix(strings.ToLower(effective), "team:") && strings.TrimSpace(effective[5:]) != "":
			wantTeam := strings.TrimSpace(effective[5:])
			if got.Role != "team_member" || got.CanAdmin || !got.CanWriteVEX || !got.IsDemoOverride ||
				!got.IsTeamScoped() || !got.CanAccessTeam(wantTeam) || got.CanAccessTeam("other-unrelated-team") {
				t.Fatalf("L4 violated for team override %q: %+v", effective, got)
			}
		default:
			if got.Role != "admin" || !got.CanAdmin || !got.CanWriteVEX || got.IsDemoOverride || got.RBACEnabled != enabled {
				t.Fatalf("L4 violated for default demo admin (hdr=%q qry=%q): %+v", hdr, qry, got)
			}
		}
	})

	// YAML loading edge cases (LoadRBACStrict + LoadRBAC)
	dir := t.TempDir()
	// Empty path -> disabled engine, no error
	eEmpty, err := LoadRBACStrict("   ")
	if err != nil || eEmpty.enabled || eEmpty.cfg.DefaultRole != "security_auditor" {
		t.Fatalf("LoadRBACStrict empty path: eng=%+v err=%v", eEmpty, err)
	}
	// Missing file -> error in strict, disabled fallback in LoadRBAC
	if _, err := LoadRBACStrict(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatal("LoadRBACStrict missing file must fail")
	}
	if eMiss := LoadRBAC(filepath.Join(dir, "missing.yaml")); eMiss.enabled {
		t.Fatalf("LoadRBAC missing file must return disabled engine: %+v", eMiss)
	}
	// Invalid YAML -> error
	badPath := filepath.Join(dir, "bad.yaml")
	_ = os.WriteFile(badPath, []byte("rules: [unterminated"), 0o600)
	if _, err := LoadRBACStrict(badPath); err == nil {
		t.Fatal("LoadRBACStrict invalid YAML must fail")
	}
	// Valid YAML with omitted default_role -> defaults to security_auditor and trims/preserves rules
	rapid.Check(t, func(t *rapid.T) {
		cfg := genRBACConfig(t)
		raw, err := yaml.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "valid.yaml")
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := LoadRBACStrict(p)
		if err != nil {
			t.Fatalf("LoadRBACStrict valid YAML failed: %v", err)
		}
		if !loaded.enabled {
			t.Fatal("loaded engine must be enabled")
		}
		if cfg.DefaultRole == "" && loaded.cfg.DefaultRole != "security_auditor" {
			t.Fatalf("empty default_role should default to security_auditor, got %q", loaded.cfg.DefaultRole)
		}
		// LoadRBAC must agree with LoadRBACStrict on valid files
		loadedNonStrict := LoadRBAC(p)
		if !loadedNonStrict.enabled || loadedNonStrict.cfg.DefaultRole != loaded.cfg.DefaultRole {
			t.Fatalf("LoadRBAC diverged from LoadRBACStrict: %+v vs %+v", loadedNonStrict, loaded)
		}
	})
}

func TestOracleRBAC_FilterVulnerabilitiesForAccess(t *testing.T) {
	t.Parallel()
	statuses := []string{"", "not_affected", "risk_accepted", "in_triage", "fixed_pending_deploy"}
	exposures := []string{"local-only", "network-exposed", "internet-exposed"}
	teams := []string{"team-a", "team-b", "team-c"}

	rapid.Check(t, func(t *rapid.T) {
		// Unscoped context returns slice unchanged (and converts nil -> empty non-nil slice)
		if unscoped := FilterVulnerabilitiesForAccess(nil, AccessContext{Role: "admin"}); unscoped == nil || len(unscoped) != 0 {
			t.Fatalf("nil vulns for unscoped must return non-nil empty slice, got %#v", unscoped)
		}

		allowedCount := rapid.IntRange(1, 2).Draw(t, "allowedCount")
		allowed := make([]string, allowedCount)
		for i := 0; i < allowedCount; i++ {
			allowed[i] = rapid.SampledFrom(teams).Draw(t, "allowedTeam")
		}
		acc := AccessContext{Role: "team_member", AllowedTeams: allowed, CanWriteVEX: true}

		numVulns := rapid.IntRange(0, 5).Draw(t, "numVulns")
		vulns := make([]VulnerabilitySummary, numVulns)
		for i := 0; i < numVulns; i++ {
			numTargets := rapid.IntRange(1, 5).Draw(t, "numTargets")
			targets := make([]VulnImpactTarget, numTargets)
			var firstVEXStatus, firstVEXJust, firstVEXExp string
			for j := 0; j < numTargets; j++ {
				tm := rapid.SampledFrom(teams).Draw(t, "targetTeam")
				st := rapid.SampledFrom(statuses).Draw(t, "targetVEX")
				targets[j] = VulnImpactTarget{
					AppID:          tm + "-app-" + rapid.SampledFrom([]string{"1", "2"}).Draw(t, "appNum"),
					Team:           tm,
					HostID:         "host-" + rapid.SampledFrom([]string{"1", "2", "3"}).Draw(t, "hostNum"),
					Exposure:       rapid.SampledFrom(exposures).Draw(t, "exp"),
					LoadedInMemory: rapid.Bool().Draw(t, "loaded"),
					VEXStatus:      st,
				}
				// Simulate ListVulnerabilities setting top-level VEX fields from the first VEX target
				if st != "" && firstVEXStatus == "" {
					firstVEXStatus = st
					firstVEXJust = "justification-from-" + tm
					firstVEXExp = "2029-01-01-" + tm
				}
			}
			vulns[i] = VulnerabilitySummary{
				ID:               "CVE-2026-000" + string(rune('1'+i)),
				VEXStatus:        firstVEXStatus,
				VEXJustification: firstVEXJust,
				VEXExpiresAt:     firstVEXExp,
				BlastRadius:      targets,
			}
		}

		got := FilterVulnerabilitiesForAccess(vulns, acc)

		// Independent model verification (L5)
		gotIdx := 0
		for _, orig := range vulns {
			var kept []VulnImpactTarget
			apps := map[string]bool{}
			hosts := map[string]bool{}
			bestReach := "local-only"
			anyLoaded := false
			firstAllowedVEX := ""
			firstAnyVEXOwnerAllowed := false
			seenAnyVEX := false
			allSuppressed := true

			for _, br := range orig.BlastRadius {
				isAllowed := modelCanAccessTeam(acc, br.Team)
				if br.VEXStatus != "" && !seenAnyVEX {
					seenAnyVEX = true
					firstAnyVEXOwnerAllowed = isAllowed
				}
				if !isAllowed {
					continue
				}
				kept = append(kept, br)
				apps[br.AppID] = true
				hosts[br.HostID] = true
				if br.LoadedInMemory {
					anyLoaded = true
				}
				if br.Exposure == "internet-exposed" {
					bestReach = "internet-exposed"
				} else if br.Exposure == "network-exposed" && bestReach != "internet-exposed" {
					bestReach = "network-exposed"
				}
				if br.VEXStatus != "" && firstAllowedVEX == "" {
					firstAllowedVEX = br.VEXStatus
				}
				if !(VEXStatement{Status: br.VEXStatus, IsExpired: false}).IsSuppressing() {
					allSuppressed = false
				}
			}

			if len(kept) == 0 {
				continue
			}
			if gotIdx >= len(got) {
				t.Fatalf("L5 violated: missing filtered vuln %s", orig.ID)
			}
			actual := got[gotIdx]
			gotIdx++

			if actual.ID != orig.ID || len(actual.BlastRadius) != len(kept) {
				t.Fatalf("L5 violated: wrong blast radius for %s: got=%d want=%d", orig.ID, len(actual.BlastRadius), len(kept))
			}
			for _, br := range actual.BlastRadius {
				if !modelCanAccessTeam(acc, br.Team) {
					t.Fatalf("L5 violated: leaked target from team %q to %v", br.Team, acc.AllowedTeams)
				}
			}
			if actual.AffectedApps != len(apps) || actual.AffectedHosts != len(hosts) {
				t.Fatalf("L5 violated: counts mismatch apps=%d/%d hosts=%d/%d",
					actual.AffectedApps, len(apps), actual.AffectedHosts, len(hosts))
			}
			if actual.Reachability != bestReach || actual.ConfirmedLoaded != anyLoaded {
				t.Fatalf("L5 violated: reachability/loaded mismatch got=(%s,%v) want=(%s,%v)",
					actual.Reachability, actual.ConfirmedLoaded, bestReach, anyLoaded)
			}
			if actual.VEXStatus != firstAllowedVEX {
				t.Fatalf("L5 violated: VEXStatus got=%q want=%q", actual.VEXStatus, firstAllowedVEX)
			}
			wantSuppressed := firstAllowedVEX != "" && allSuppressed
			if actual.IsSuppressed != wantSuppressed {
				t.Fatalf("L5 violated: IsSuppressed got=%v want=%v (kept targets=%+v)", actual.IsSuppressed, wantSuppressed, kept)
			}
			// Must NEVER leak another team's VEXJustification / VEXExpiresAt
			if !firstAnyVEXOwnerAllowed {
				if actual.VEXJustification != "" || actual.VEXExpiresAt != "" {
					t.Fatalf("L5 violated: leaked other team's VEX metadata: just=%q exp=%q (acc=%v orig=%+v)",
						actual.VEXJustification, actual.VEXExpiresAt, acc.AllowedTeams, orig)
				}
			}
		}
		if gotIdx != len(got) {
			t.Fatalf("L5 violated: unexpected extra vulns returned: got=%d want=%d", len(got), gotIdx)
		}
	})
}
