package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
	"pgregory.net/rapid"
)

// TestSCIMOracle_RBACResolutionAndDeprovisioning verifies SCIM 2.0 security invariants:
// 1. A user in a team_member group with empty team slug NEVER escalates to org-wide security_auditor.
// 2. Unrecognized/typo KaronRole values NEVER silently escalate to org-wide security_auditor.
// 3. Deprovisioning (active=false) ALWAYS wins when multiple rows match email/user_name.
// 4. Non-primary emails select the first non-empty email deterministically (primary still wins).
// 5. SCIM PATCH accepts Entra ID string booleans ("False"/"True") and case-insensitive map keys.
func TestSCIMOracle_RBACResolutionAndDeprovisioning(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Empty team slug in team_member group must NEVER escalate to security_auditor!
	for _, emptyTeamGroup := range []string{"karon-team-", "karon:team:", "team:", "  karon-team-  "} {
		st, err := OpenStore(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		u, err := st.UpsertSCIMUser(ctx, SCIMUser{UserName: "bob@acme.io", Active: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.UpsertSCIMGroup(ctx, SCIMGroup{
			DisplayName: emptyTeamGroup,
			Members:     []SCIMGroupMember{{Value: u.ID}},
		}); err != nil {
			t.Fatal(err)
		}
		acc, found, revoked := st.ResolveSCIMAccess(ctx, "bob@acme.io")
		st.Close()
		if revoked {
			t.Fatalf("group %q unexpectedly revoked active user", emptyTeamGroup)
		}
		if found && acc.Role == "security_auditor" {
			t.Fatalf("PRIVILEGE ESCALATION: empty-team group %q escalated user to org-wide security_auditor: %+v", emptyTeamGroup, acc)
		}
		if found && acc.Role == "admin" {
			t.Fatalf("PRIVILEGE ESCALATION: empty-team group %q escalated user to admin: %+v", emptyTeamGroup, acc)
		}
	}

	// 2. Explicit invalid/typo KaronRole must NEVER escalate to org-wide security_auditor!
	{
		st, err := OpenStore(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		u, err := st.UpsertSCIMUser(ctx, SCIMUser{UserName: "carol@acme.io", Active: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.UpsertSCIMGroup(ctx, SCIMGroup{
			DisplayName: "custom-group",
			KaronRole:   "readonly_typo",
			Members:     []SCIMGroupMember{{Value: u.ID}},
		}); err != nil {
			t.Fatal(err)
		}
		acc, found, _ := st.ResolveSCIMAccess(ctx, "carol@acme.io")
		if found && (acc.Role == "security_auditor" || acc.Role == "admin") {
			t.Fatalf("PRIVILEGE ESCALATION: unrecognized KaronRole 'readonly_typo' granted %q", acc.Role)
		}
	}

	// 3. Deprovisioned (active=false) row MUST always win over any other row sharing email/userName.
	{
		st, err := OpenStore(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		// Row A (lexicographically earlier ID, active=true, user_name=dave@acme.io, email=other@acme.io)
		if _, err := st.UpsertSCIMUser(ctx, SCIMUser{
			ID:       "usr_0001_active",
			UserName: "dave@acme.io",
			Active:   true,
			Emails:   []SCIMEmail{{Value: "other@acme.io", Primary: true}},
		}); err != nil {
			t.Fatal(err)
		}
		// Row B (lexicographically later ID, active=false, user_name=dave_corp, email=dave@acme.io)
		if _, err := st.UpsertSCIMUser(ctx, SCIMUser{
			ID:       "usr_9999_revoked",
			UserName: "dave_corp",
			Active:   false,
			Emails:   []SCIMEmail{{Value: "dave@acme.io", Primary: true}},
		}); err != nil {
			t.Fatal(err)
		}
		_, _, revoked := st.ResolveSCIMAccess(ctx, "dave@acme.io")
		if !revoked {
			t.Fatal("DEPROVISIONING BYPASS: active=false row was shadowed by active=true row on same email/userName")
		}
	}

	// 4. First non-empty email wins when no email has Primary=true; Primary=true still overrides.
	{
		st, err := OpenStore(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		u, err := st.UpsertSCIMUser(ctx, SCIMUser{
			UserName: "erin",
			Active:   true,
			Emails: []SCIMEmail{
				{Value: "  "},
				{Value: "first@acme.io", Primary: false},
				{Value: "second@acme.io", Primary: false},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(u.Emails) != 1 || u.Emails[0].Value != "first@acme.io" {
			t.Fatalf("expected first non-empty email first@acme.io, got %+v", u.Emails)
		}
	}

	// 5. Entra ID SCIM PATCH string booleans ("False"/"True") and mixed-case map keys must take effect!
	{
		st, err := OpenStore(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		srv := NewServerWithOptions(st, NewCVEEnricher(st), ServerOptions{SCIMToken: "tok-123"})
		u, err := st.UpsertSCIMUser(ctx, SCIMUser{UserName: "entra@acme.io", Active: true})
		if err != nil {
			t.Fatal(err)
		}

		// Entra ID sends "value": "False" (string) on path "active"
		req1 := httptest.NewRequest(http.MethodPatch, "/scim/v2/Users/"+u.ID,
			strings.NewReader(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Replace","path":"active","value":"False"}]}`))
		req1.Header.Set("Authorization", "Bearer tok-123")
		rec1 := httptest.NewRecorder()
		srv.ServeHTTP(rec1, req1)
		if rec1.Code != http.StatusOK {
			t.Fatalf("PATCH string False status=%d body=%s", rec1.Code, rec1.Body.String())
		}
		_, _, revoked := st.ResolveSCIMAccess(ctx, "entra@acme.io")
		if !revoked {
			t.Fatal("Entra ID SCIM PATCH with string \"False\" failed to deactivate user!")
		}

		// Re-activate via path-less map with mixed-case "Active": "True"
		req2 := httptest.NewRequest(http.MethodPatch, "/scim/v2/Users/"+u.ID,
			strings.NewReader(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","value":{"Active":"True"}}]}`))
		req2.Header.Set("Authorization", "Bearer tok-123")
		rec2 := httptest.NewRecorder()
		srv.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusOK {
			t.Fatalf("PATCH map Active=True status=%d", rec2.Code)
		}
		gotU, err := st.GetSCIMUser(ctx, u.ID)
		if err != nil || !gotU.Active {
			t.Fatalf("expected user reactivated via map Active=\"True\", got active=%v err=%v", gotU != nil && gotU.Active, err)
		}
	}

	// 6. Property: arbitrary combinations of SCIM groups always satisfy RBAC monotonicity and fail-closed scoping.
	propStore, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer propStore.Close()
	rapid.Check(t, func(rt *rapid.T) {
		st := propStore
		for _, tbl := range []string{"scim_group_members", "scim_groups", "scim_users"} {
			if _, err := st.exec(ctx, "DELETE FROM "+tbl); err != nil {
				rt.Fatal(err)
			}
		}
		active := rapid.Bool().Draw(rt, "active")
		u, err := st.UpsertSCIMUser(ctx, SCIMUser{UserName: "prop@acme.io", Active: active})
		if err != nil {
			rt.Fatal(err)
		}
		groupPool := []string{"karon-admin", "karon-auditor", "karon-team-pay", "karon-team-core", "karon-team-", "team:"}
		nGroups := rapid.IntRange(0, 4).Draw(rt, "nGroups")
		hasAdmin, hasAuditor := false, false
		expectedTeams := map[string]bool{}
		for i := 0; i < nGroups; i++ {
			gn := rapid.SampledFrom(groupPool).Draw(rt, "group")
			if _, err := st.UpsertSCIMGroup(ctx, SCIMGroup{
				DisplayName: gn,
				Members:     []SCIMGroupMember{{Value: u.ID}},
			}); err != nil {
				rt.Fatal(err)
			}
			switch gn {
			case "karon-admin":
				hasAdmin = true
			case "karon-auditor":
				hasAuditor = true
			case "karon-team-pay":
				expectedTeams["pay"] = true
			case "karon-team-core":
				expectedTeams["core"] = true
			}
		}
		acc, found, revoked := st.ResolveSCIMAccess(ctx, "prop@acme.io")
		if !active {
			if !revoked || acc.CanAdmin || acc.CanWriteVEX {
				rt.Fatalf("inactive user must be revoked with zero privileges: acc=%+v revoked=%v", acc, revoked)
			}
			return
		}
		if revoked {
			rt.Fatalf("active user unexpectedly revoked")
		}
		if hasAdmin {
			if !found || acc.Role != "admin" {
				rt.Fatalf("expected admin role, got found=%v acc=%+v", found, acc)
			}
		} else if hasAuditor {
			if !found || acc.Role != "security_auditor" {
				rt.Fatalf("expected security_auditor, got found=%v acc=%+v", found, acc)
			}
		} else if len(expectedTeams) > 0 {
			if !found || acc.Role != "team_member" || len(acc.AllowedTeams) != len(expectedTeams) {
				rt.Fatalf("expected team_member for %v, got found=%v acc=%+v", expectedTeams, found, acc)
			}
		} else {
			if found {
				rt.Fatalf("user with no valid role/team groups must not be granted SCIM access: acc=%+v", acc)
			}
		}
	})
}

// TestWebhookOracle_VEXSuppressionDedupAndExpiry verifies AlertNotifier & EvaluateSnapshotAlerts invariants:
// 1. VEX-suppressed CVEs (IsSuppressed or all BlastRadius targets suppressed) NEVER trigger webhook alerts.
// 2. Duplicate CVE IDs or duplicate OperationalAlert fingerprints within one batch are deduplicated.
// 3. FixedVersion chooses the highest recommended fix version; empty Environment does not produce "app ()".
// 4. A valid mTLS cert expiring in +12 hours is NOT marked "EXPIRED" (CRITICAL).
func TestWebhookOracle_VEXSuppressionDedupAndExpiry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Property 1: VEX suppression + intra-batch deduplication + fix version selection.
	rapid.Check(t, func(rt *rapid.T) {
		var delivered []WebhookPayload
		n := NewAlertNotifier("https://hooks.example.test/webhook")
		n.httpClient = &http.Client{
			Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
				var p WebhookPayload
				_ = json.NewDecoder(r.Body).Decode(&p)
				delivered = append(delivered, p)
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok")), Header: make(http.Header)}, nil
			}),
		}

		isSuppressed := rapid.Bool().Draw(rt, "isSuppressed")
		t1Vex := rapid.SampledFrom([]string{"", "under_investigation", "fixed_pending_deploy", "not_affected", "false_positive", "risk_accepted"}).Draw(rt, "t1Vex")
		t2Vex := rapid.SampledFrom([]string{"", "under_investigation", "fixed_pending_deploy", "not_affected", "false_positive", "risk_accepted"}).Draw(rt, "t2Vex")
		dupInBatch := rapid.Bool().Draw(rt, "dupInBatch")

		v := VulnerabilitySummary{
			ID:           "CVE-2026-7777",
			Severity:     "CRITICAL",
			CVSSScore:    9.8,
			IsKEV:        true,
			IsSuppressed: isSuppressed,
			BlastRadius: []VulnImpactTarget{
				{AppName: "app-a", Environment: "", Team: "team-a", VEXStatus: t1Vex, FixedVersion: "1.2.0"},
				{AppName: "app-b", Environment: "prod", Team: "team-b", VEXStatus: t2Vex, FixedVersion: "2.0.0"},
			},
		}
		vulns := []VulnerabilitySummary{v}
		if dupInBatch {
			vulns = append(vulns, v)
		}

		sent, err := n.NotifyNewCriticalOrKEV(ctx, vulns)
		if err != nil {
			rt.Fatalf("NotifyNewCriticalOrKEV: %v", err)
		}

		t1Active := !(VEXStatement{Status: t1Vex}).IsSuppressing()
		t2Active := !(VEXStatement{Status: t2Vex}).IsSuppressing()
		expectSend := !isSuppressed && (t1Active || t2Active)

		if !expectSend {
			if sent != 0 || len(delivered) != 0 {
				rt.Fatalf("VEX-suppressed CVE triggered webhook! isSuppressed=%v t1=%q t2=%q sent=%d", isSuppressed, t1Vex, t2Vex, sent)
			}
			return
		}
		if sent != 1 || len(delivered) != 1 || len(delivered[0].Findings) != 1 {
			rt.Fatalf("expected exactly 1 deduplicated finding (dupInBatch=%v), got sent=%d payloads=%d", dupInBatch, sent, len(delivered))
		}
		f := delivered[0].Findings[0]
		for _, lbl := range f.AffectedApps {
			if strings.Contains(lbl, "()") {
				rt.Fatalf("empty environment produced malformed label %q", lbl)
			}
		}
		if t1Active && t2Active && f.FixedVersion != "2.0.0" {
			rt.Fatalf("expected highest FixedVersion 2.0.0, got %q", f.FixedVersion)
		}
		if !t1Active && containsStr(f.AffectedApps, "app-a") {
			rt.Fatalf("suppressed target app-a leaked into AffectedApps: %v", f.AffectedApps)
		}
		if !t2Active && containsStr(f.AffectedApps, "app-b (prod)") {
			rt.Fatalf("suppressed target app-b leaked into AffectedApps: %v", f.AffectedApps)
		}
	})

	// Property 2: NotifyOperationalAlerts deduplicates duplicate fingerprints within the same batch
	// AND does not coalesce distinct empty-fingerprint alerts into a single key.
	{
		var payloads []OperationalAlertPayload
		n := NewAlertNotifier("https://hooks.example.test/ops")
		n.httpClient = &http.Client{
			Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
				var p OperationalAlertPayload
				_ = json.NewDecoder(r.Body).Decode(&p)
				payloads = append(payloads, p)
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok")), Header: make(http.Header)}, nil
			}),
		}
		alerts := []OperationalAlert{
			{Fingerprint: "dup-fp", Kind: "shadow_workload", Severity: "HIGH", Summary: "s1"},
			{Fingerprint: "dup-fp", Kind: "shadow_workload", Severity: "HIGH", Summary: "s1"},
			{Fingerprint: "", Kind: "shadow_workload", Severity: "HIGH", Hostname: "h1", Summary: "a"},
			{Fingerprint: "", Kind: "shadow_workload", Severity: "HIGH", Hostname: "h2", Summary: "b"},
		}
		sent, err := n.NotifyOperationalAlerts(ctx, alerts)
		if err != nil {
			t.Fatalf("NotifyOperationalAlerts: %v", err)
		}
		if sent != 3 || len(payloads) != 1 || len(payloads[0].Alerts) != 3 {
			t.Fatalf("expected 3 unique alerts (1 deduped dup-fp + 2 distinct empty-fp), got sent=%d payloads=%+v", sent, payloads)
		}
	}

	// Property 3: Valid mTLS cert expiring in (0, 24h) must NEVER be reported as "EXPIRED" / CRITICAL.
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	snap := &model.Snapshot{AgentID: "ag-1", Host: model.HostInfo{Hostname: "h-1"}, App: model.AppMeta{Name: "api"}}
	rapid.Check(t, func(rt *rapid.T) {
		hoursOffset := rapid.IntRange(-48, 900).Draw(rt, "hoursOffset")
		notAfter := baseNow.Add(time.Duration(hoursOffset) * time.Hour)
		alerts := EvaluateSnapshotAlerts(snap, "ag-1.internal", notAfter, baseNow)

		isExpired := !notAfter.After(baseNow)
		within30d := notAfter.Sub(baseNow) <= mtlsExpiryAlertDays*24*time.Hour

		if !within30d {
			if len(alerts) != 0 {
				rt.Fatalf("cert expiring in %dh (>30d) should not alert: %+v", hoursOffset, alerts)
			}
			return
		}
		if len(alerts) != 1 {
			rt.Fatalf("expected 1 mTLS alert for offset=%dh, got %d", hoursOffset, len(alerts))
		}
		a := alerts[0]
		if isExpired {
			if a.Severity != "CRITICAL" || !strings.Contains(a.Summary, "EXPIRED") {
				rt.Fatalf("expired cert (offset=%dh) should be CRITICAL EXPIRED, got sev=%q summary=%q", hoursOffset, a.Severity, a.Summary)
			}
		} else {
			if a.Severity == "CRITICAL" || strings.Contains(a.Summary, "EXPIRED") {
				rt.Fatalf("still-valid cert (offset=+%dh) falsely marked EXPIRED/CRITICAL: sev=%q summary=%q", hoursOffset, a.Severity, a.Summary)
			}
		}
	})
}
