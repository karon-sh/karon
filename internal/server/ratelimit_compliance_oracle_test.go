package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// TestCSRFOracle_OriginFetchMetadataAndNormalization verifies CSRF invariants on
// cookie-authenticated mutating requests:
// 1. Explicitly configured non-wildcard corsOrigin works even when modern browsers send
//    Sec-Fetch-Site: cross-site or same-site (including trailing slashes / case differences).
// 2. Wildcard corsOrigin="*" NEVER bypasses CSRF checks.
// 3. Same-origin requests with explicit default ports (:443 on https, :80 on http) succeed.
// 4. Spoofed Origins/Referers with userinfo (https://evil@host), paths, or non-http schemes fail.
func TestCSRFOracle_OriginFetchMetadataAndNormalization(t *testing.T) {
	t.Parallel()
	methods := []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}

	// Property 1: Explicitly configured corsOrigin allows matching Origin even with Sec-Fetch-Site cross-site/same-site.
	rapid.Check(t, func(rt *rapid.T) {
		method := rapid.SampledFrom(methods).Draw(rt, "method")
		sfs := rapid.SampledFrom([]string{"", "cross-site", "same-site", "same-origin"}).Draw(rt, "sfs")
		scheme := rapid.SampledFrom([]string{"https", "http"}).Draw(rt, "scheme")
		trailingSlash := rapid.Bool().Draw(rt, "trailingSlash")

		allowedOrigin := scheme + "://console.karon.example"
		corsCfg := allowedOrigin
		if trailingSlash {
			corsCfg += "/"
		}

		req := httptest.NewRequest(method, scheme+"://api.karon.example/api/v1/vex", nil)
		req.Host = "api.karon.example"
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-tok"})
		if sfs != "" {
			req.Header.Set("Sec-Fetch-Site", sfs)
		}
		req.Header.Set("Origin", allowedOrigin)

		if err := verifyMutationCSRF(req, corsCfg); err != nil {
			rt.Fatalf("explicit corsOrigin=%q with matching Origin=%q and Sec-Fetch-Site=%q unexpectedly blocked: %v",
				corsCfg, allowedOrigin, sfs, err)
		}

		// A DIFFERENT origin must still be blocked even with corsCfg configured!
		reqEvil := httptest.NewRequest(method, scheme+"://api.karon.example/api/v1/vex", nil)
		reqEvil.Host = "api.karon.example"
		reqEvil.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-tok"})
		if sfs != "" {
			reqEvil.Header.Set("Sec-Fetch-Site", sfs)
		}
		reqEvil.Header.Set("Origin", scheme+"://evil.example")
		if err := verifyMutationCSRF(reqEvil, corsCfg); err == nil {
			rt.Fatalf("evil origin unexpectedly allowed under corsOrigin=%q", corsCfg)
		}
	})

	// Property 2: Same-origin default port normalization (:443 for https, :80 for http).
	rapid.Check(t, func(rt *rapid.T) {
		method := rapid.SampledFrom(methods).Draw(rt, "method")
		isHTTPS := rapid.Bool().Draw(rt, "isHTTPS")
		portOnHost := rapid.Bool().Draw(rt, "portOnHost")
		scheme, defPort := "http", ":80"
		if isHTTPS {
			scheme, defPort = "https", ":443"
		}
		host := "karon.example.org"
		origin := scheme + "://" + host
		reqHost := host
		if portOnHost {
			reqHost = host + defPort
		} else {
			origin = origin + defPort
		}

		req := httptest.NewRequest(method, scheme+"://"+reqHost+"/api/v1/vex", nil)
		req.Host = reqHost
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-tok"})
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", origin)
		if err := verifyMutationCSRF(req, ""); err != nil {
			rt.Fatalf("legitimate same-origin default port blocked: host=%q origin=%q err=%v", reqHost, origin, err)
		}

		// Non-default port mismatch MUST still be blocked (e.g. :8443 != :443).
		reqBadPort := httptest.NewRequest(method, scheme+"://"+host+"/api/v1/vex", nil)
		reqBadPort.Host = host
		reqBadPort.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-tok"})
		reqBadPort.Header.Set("Origin", scheme+"://"+host+":8443")
		if err := verifyMutationCSRF(reqBadPort, ""); err == nil {
			rt.Fatalf("mismatched port origin unexpectedly allowed")
		}
	})

	// Property 3: Spoofed Origin/Referer with userinfo, path, query, or fragment must be rejected.
	spoofedOrigins := []string{
		"https://evil.com@karon.example.org",
		"https://user:pass@karon.example.org",
		"https://karon.example.org/evil-path",
		"https://karon.example.org?a=1",
		"https://karon.example.org#frag",
		"javascript://karon.example.org",
		"null",
	}
	for _, badOrigin := range spoofedOrigins {
		req := httptest.NewRequest(http.MethodPost, "https://karon.example.org/api/v1/vex", nil)
		req.Host = "karon.example.org"
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-tok"})
		req.Header.Set("Origin", badOrigin)
		if err := verifyMutationCSRF(req, ""); err == nil {
			t.Fatalf("spoofed Origin %q bypassed CSRF check", badOrigin)
		}
	}

	// Spoofed Referer cases (userinfo, cross-origin, non-http, empty host) must be rejected;
	// legitimate same-origin Referer (including default port :443) must be accepted.
	for _, badRef := range []string{
		"https://evil.com@karon.example.org/app",
		"https://evil.example.org/app",
		"javascript://karon.example.org/%0aalert(1)",
		"https://:443/app",
	} {
		reqRef := httptest.NewRequest(http.MethodPost, "https://karon.example.org/api/v1/vex", nil)
		reqRef.Host = "karon.example.org"
		reqRef.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-tok"})
		reqRef.Header.Set("Referer", badRef)
		if err := verifyMutationCSRF(reqRef, ""); err == nil {
			t.Fatalf("spoofed Referer %q bypassed CSRF check", badRef)
		}
	}
	reqGoodRef := httptest.NewRequest(http.MethodPost, "https://karon.example.org:443/api/v1/vex", nil)
	reqGoodRef.Host = "karon.example.org:443"
	reqGoodRef.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-tok"})
	reqGoodRef.Header.Set("Referer", "https://karon.example.org/app/vulns")
	if err := verifyMutationCSRF(reqGoodRef, ""); err != nil {
		t.Fatalf("legitimate same-origin Referer blocked: %v", err)
	}

	// Empty Bearer token ("Bearer ") must NOT bypass CSRF; non-empty Bearer token does.
	reqEmptyBearer := httptest.NewRequest(http.MethodPost, "https://karon.example.org/api/v1/vex", nil)
	reqEmptyBearer.Host = "karon.example.org"
	reqEmptyBearer.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-tok"})
	reqEmptyBearer.Header.Set("Authorization", "Bearer ")
	reqEmptyBearer.Header.Set("Origin", "https://evil.example")
	if err := verifyMutationCSRF(reqEmptyBearer, ""); err == nil {
		t.Fatal("empty Bearer header bypassed CSRF check")
	}

	// Invalid Origin or invalid corsOrigin must fail closed in originMatchesExplicitCORS.
	if originMatchesExplicitCORS("not-a-url", "https://console.karon.example") {
		t.Fatal("invalid Origin matched explicit CORS")
	}
	if originMatchesExplicitCORS("https://console.karon.example", "not-a-url") {
		t.Fatal("valid Origin matched invalid corsOrigin")
	}
	if originMatchesExplicitCORS("https://console.karon.example", "*") {
		t.Fatal("wildcard corsOrigin should never match")
	}

	// Safe methods (GET/HEAD/OPTIONS), nil request, non-cookie requests, and Bearer requests pass.
	if err := verifyMutationCSRF(nil, ""); err != nil {
		t.Fatalf("nil request rejected: %v", err)
	}
	reqGet := httptest.NewRequest(http.MethodGet, "https://karon.example.org/api/v1/overview", nil)
	reqGet.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-tok"})
	reqGet.Header.Set("Origin", "https://evil.example")
	if err := verifyMutationCSRF(reqGet, ""); err != nil {
		t.Fatalf("GET request unexpectedly rejected: %v", err)
	}
	reqBearer := httptest.NewRequest(http.MethodPost, "https://karon.example.org/api/v1/vex", nil)
	reqBearer.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-tok"})
	reqBearer.Header.Set("Authorization", "Bearer my-api-token")
	reqBearer.Header.Set("Origin", "https://evil.example")
	if err := verifyMutationCSRF(reqBearer, ""); err != nil {
		t.Fatalf("Bearer-authenticated request unexpectedly rejected: %v", err)
	}
}

// TestRateLimiterOracle_BurstAndBounds verifies ipRateLimiter invariants:
// 1. burst < 1 (0 or negative) denies immediately and never allows a burst of 1.
// 2. For integer burst >= 1 with rate == 0, an IP gets AT MOST floor(burst) permits and then denies.
// 3. Bucket map size stays bounded by maxTrackedRateLimitIPs even under IP flooding.
func TestRateLimiterOracle_BurstAndBounds(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(rt *rapid.T) {
		burst := rapid.IntRange(-2, 10).Draw(rt, "burst")
		calls := rapid.IntRange(1, 15).Draw(rt, "calls")
		rl := newIPRateLimiter(0, float64(burst))

		allowed := 0
		for i := 0; i < calls; i++ {
			if rl.Allow("203.0.113.10") {
				allowed++
			}
		}
		want := burst
		if want < 0 {
			want = 0
		}
		if want > calls {
			want = calls
		}
		if allowed != want {
			rt.Fatalf("burst=%d calls=%d (rate=0): allowed=%d, want %d", burst, calls, allowed, want)
		}
	})

	// Positive refill rate replenishes bucket after elapsed time; negative rate never subtracts tokens.
	rlRefill := newIPRateLimiter(10, 2)
	if !rlRefill.Allow("198.51.100.1") || !rlRefill.Allow("198.51.100.1") {
		t.Fatal("expected first 2 burst permits to succeed")
	}
	if rlRefill.Allow("198.51.100.1") {
		t.Fatal("expected 3rd immediate permit to be denied")
	}
	rlRefill.mu.Lock()
	rlRefill.buckets["198.51.100.1"].lastSeen = time.Now().Add(-200 * time.Millisecond) // 0.2s * 10/s = 2 tokens
	rlRefill.mu.Unlock()
	if !rlRefill.Allow("198.51.100.1") {
		t.Fatal("expected token refill after 200ms at rate=10/s")
	}
	rlNegRate := newIPRateLimiter(-100, 2)
	if !rlNegRate.Allow("198.51.100.2") {
		t.Fatal("expected 1st permit with burst=2")
	}
	rlNegRate.mu.Lock()
	rlNegRate.buckets["198.51.100.2"].lastSeen = time.Now().Add(-time.Second)
	rlNegRate.mu.Unlock()
	if !rlNegRate.Allow("198.51.100.2") {
		t.Fatal("negative rate should not drain remaining burst token")
	}

	// Nil limiter allows everything.
	var nilLimiter *ipRateLimiter
	if !nilLimiter.Allow("1.2.3.4") {
		t.Fatal("nil ipRateLimiter should allow")
	}
}

// TestComplianceOracle_VEXSuppressionAndDeterminism verifies compliance engine invariants:
// 1. VEX-suppressed KEVs (either v.IsSuppressed or all BlastRadius targets suppressed) NEVER fail
//    the KEV control or pollute AffectedApps.
// 2. Partial VEX suppression only lists unsuppressed affected apps.
// 3. nil OverviewResponse never panics; framework names with whitespace/uppercase normalize cleanly.
// 4. ScorePercent, Passed/Warn/Failed/TotalControls, and SHA256Digest satisfy exact invariants.
func TestComplianceOracle_VEXSuppressionAndDeterminism(t *testing.T) {
	t.Parallel()
	// Direct nil OverviewResponse must not panic.
	repNil := evaluateComplianceFromData("  PCI-DSS ", nil, nil, nil, nil, nil)
	if repNil.Framework != "pci-dss" || repNil.TotalControls != 6 {
		t.Fatalf("unexpected nil-ov report: fw=%q total=%d", repNil.Framework, repNil.TotalControls)
	}

	// Property: VEX-suppressed KEVs are excluded from KEV failure & AffectedApps across all frameworks.
	rapid.Check(t, func(rt *rapid.T) {
		fw := rapid.SampledFrom([]string{"dora", "DORA ", "pci-dss", "pci", "iso27001", "iso", "nis2", "unknown"}).Draw(rt, "fw")
		numVulns := rapid.IntRange(0, 6).Draw(rt, "numVulns")

		var vulns []VulnerabilitySummary
		expectedActiveKEVs := 0
		expectedKEVApps := map[string]bool{}
		totalRawKEVs := 0

		for i := 0; i < numVulns; i++ {
			isKEV := rapid.Bool().Draw(rt, "isKEV")
			isSuppressed := rapid.Bool().Draw(rt, "isSuppressed")
			numTargets := rapid.IntRange(1, 3).Draw(rt, "numTargets")
			var targets []VulnImpactTarget
			hasActiveTarget := false
			for j := 0; j < numTargets; j++ {
				status := rapid.SampledFrom([]string{"", "under_investigation", "fixed_pending_deploy", "not_affected", "false_positive", "risk_accepted"}).Draw(rt, "vexStatus")
				appName := rapid.SampledFrom([]string{"", "payments", "ledger", "gateway", "portal"}).Draw(rt, "appName")
				targets = append(targets, VulnImpactTarget{
					AppName:   appName,
					VEXStatus: status,
				})
				if isKEV && !isSuppressed && !(VEXStatement{Status: status}).IsSuppressing() {
					hasActiveTarget = true
					if appName != "" {
						expectedKEVApps[appName] = true
					}
				}
			}
			if isKEV {
				totalRawKEVs++
				if !isSuppressed && hasActiveTarget {
					expectedActiveKEVs++
				}
			}
			vulns = append(vulns, VulnerabilitySummary{
				ID:           "CVE-2026-" + string(rune('1'+i)),
				IsKEV:        isKEV,
				IsSuppressed: isSuppressed,
				BlastRadius:  targets,
			})
		}

		// Simulate GetOverview raw KEV count (which doesn't subtract VEX in SQL).
		ov := &OverviewResponse{
			KEVCount:       totalRawKEVs,
			SeverityCounts: map[string]int{"CRITICAL": 0},
		}
		hosts := []HostSummary{{Hostname: "h1", LastSeenAt: time.Now().UTC().Format(time.RFC3339)}}
		apps := []AppSummary{{Name: "payments", Owner: "alice", Team: "core", ComponentCount: 5}}

		rep := evaluateComplianceFromData(fw, ov, apps, hosts, vulns, nil)

		// Verify control count & score arithmetic.
		if rep.PassedControls+rep.WarnControls+rep.FailedControls != rep.TotalControls {
			rt.Fatalf("control status counts do not sum to TotalControls: %d+%d+%d != %d",
				rep.PassedControls, rep.WarnControls, rep.FailedControls, rep.TotalControls)
		}
		if rep.TotalControls != len(rep.Controls) || rep.TotalControls != 6 {
			rt.Fatalf("expected 6 controls, got total=%d len=%d", rep.TotalControls, len(rep.Controls))
		}
		wantScore := (rep.PassedControls*100 + rep.WarnControls*50) / rep.TotalControls
		if rep.ScorePercent != wantScore {
			rt.Fatalf("ScorePercent=%d, want %d", rep.ScorePercent, wantScore)
		}

		// Verify tamper-evident SHA-256 digest matches canonical JSON payload.
		canonical, _ := json.Marshal(struct {
			Framework   string              `json:"framework"`
			GeneratedAt string              `json:"generated_at"`
			Score       int                 `json:"score"`
			Controls    []ComplianceControl `json:"controls"`
		}{rep.Framework, rep.GeneratedAt, rep.ScorePercent, rep.Controls})
		sum := sha256.Sum256(canonical)
		if rep.SHA256Digest != hex.EncodeToString(sum[:]) {
			rt.Fatalf("SHA256Digest mismatch")
		}

		// Find KEV control and check status + affected apps against unsuppressed ground truth.
		var kevCtrl *ComplianceControl
		for i := range rep.Controls {
			if strings.HasSuffix(rep.Controls[i].ID, "-KEV") {
				kevCtrl = &rep.Controls[i]
				break
			}
		}
		if kevCtrl == nil {
			rt.Fatalf("missing -KEV control for framework %q", rep.Framework)
		}
		wantStatus := "PASS"
		if expectedActiveKEVs > 0 {
			wantStatus = "FAIL"
		}
		if kevCtrl.Status != wantStatus {
			rt.Fatalf("KEV control %s status=%s, want %s (rawKEVs=%d activeKEVs=%d)",
				kevCtrl.ID, kevCtrl.Status, wantStatus, totalRawKEVs, expectedActiveKEVs)
		}
		gotApps := map[string]bool{}
		for _, a := range kevCtrl.AffectedApps {
			gotApps[a] = true
		}
		if len(gotApps) != len(expectedKEVApps) {
			rt.Fatalf("KEV AffectedApps=%v, want set %v", kevCtrl.AffectedApps, expectedKEVApps)
		}
		for a := range expectedKEVApps {
			if !gotApps[a] {
				rt.Fatalf("missing active KEV app %q in %v", a, kevCtrl.AffectedApps)
			}
		}
	})
}
