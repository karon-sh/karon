package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"
)

/*
Oracle: Security Perimeter — Audit Hash Chain, CSV Injection Guard & OIDC Auth Helpers

Owns:
  - AuditLogger (Record, List, VerifyAuditChain) (internal/server/audit.go)
  - sanitizeCSVCell, escapeYAMLDoubleQuoted (internal/server/security_helpers.go)
  - AuthManager (signSessionToken, verifySessionToken, resolveRedirectURL, isSecureRequest) (internal/server/auth.go)

Laws:
  L1 (Audit hash-chain immutability & limit clamping — audit.go:95-206):
     For every sequence of recorded AuditEvents (even when callers mutate their Details map
     after Record, and even when more than ring capacity events are recorded):
       - VerifyAuditChain succeeds on every chronological List slice.
       - Any single-field mutation to a returned event causes VerifyAuditChain to fail.
       - List(limit) clamps limit > capacity to capacity (never shrinks to 100), and <= 0 to 100.

  L2 (OWASP CSV formula-injection guard — security_helpers.go:76-89):
     For every string whose first non-whitespace character (ignoring spaces, tabs, CR, LF)
     is one of '=', '+', '-', '@', OR that starts with '\t', '\r', or '\n', sanitizeCSVCell
     prefixes the cell with a leading single quote "'". Plain safe cells stay unchanged.

  L3 (Session token integrity & proxy proto — auth.go:240-295):
     Signed tokens round-trip through verifySessionToken iff Email (trimmed) is non-empty,
     Exp >= now, and neither payload nor signature is tampered. Multi-hop X-Forwarded-Proto
     headers whose first hop is "https" (e.g. "https, http") are recognized as secure HTTPS.
*/

func TestOracleSecurity_AuditLogChainAndClamping(t *testing.T) {
	t.Parallel()
	// L1: Limit clamping > capacity must clamp to capacity, not 100
	alCap, err := NewAuditLogger("")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		alCap.Record(AuditEvent{Action: "test.action", Actor: "bot"})
	}
	if got := len(alCap.List("", 501, true)); got != 200 {
		t.Fatalf("L1 List(limit=501) returned %d events, want 200 (must clamp to capacity, not 100)", got)
	}
	if got := len(alCap.List("", 0, true)); got != 100 {
		t.Fatalf("L1 List(limit=0) returned %d events, want default 100", got)
	}

	rapid.Check(t, func(t *rapid.T) {
		al, err := NewAuditLogger("")
		if err != nil {
			t.Fatal(err)
		}
		al.capacity = rapid.IntRange(3, 12).Draw(t, "cap")

		nEvents := rapid.IntRange(1, 20).Draw(t, "nEvents")
		for i := 0; i < nEvents; i++ {
			details := map[string]any{
				"idx": i,
				"tag": rapid.SampledFrom([]string{"alpha", "beta", "gamma"}).Draw(t, "tag"),
			}
			ev := al.Record(AuditEvent{
				Action: rapid.SampledFrom([]string{"vex.save", "vex.delete", "cve.sync"}).Draw(t, "action"),
				Actor:  rapid.SampledFrom([]string{"", "alice@example.org", "bob@example.org"}).Draw(t, "actor"),
				Status: rapid.SampledFrom([]string{"", "ok", "denied"}).Draw(t, "status"),
				Details: details,
			})
			// Mutate caller's map AFTER Record — stored audit chain MUST remain untampered!
			details["tag"] = "MUTATED_BY_CALLER"
			details["injected"] = true
			if ev.Actor == "" || ev.Status == "" || ev.EntryHash == "" {
				t.Fatalf("L1 Record left default/hash empty: %+v", ev)
			}
		}

		allChrono := al.List("", al.capacity+50, true)
		wantLen := nEvents
		if wantLen > al.capacity {
			wantLen = al.capacity
		}
		if len(allChrono) != wantLen {
			t.Fatalf("L1 ring length got=%d want=%d (cap=%d n=%d)", len(allChrono), wantLen, al.capacity, nEvents)
		}
		if err := VerifyAuditChain(allChrono); err != nil {
			t.Fatalf("L1 VerifyAuditChain failed on untampered log: %v", err)
		}

		// Reverse order matches chronological reversed
		rev := al.List("", al.capacity+50, false)
		for i := range rev {
			if rev[i].Seq != allChrono[len(allChrono)-1-i].Seq {
				t.Fatalf("L1 reverse order mismatch at %d: %d vs %d", i, rev[i].Seq, allChrono[len(allChrono)-1-i].Seq)
			}
		}

		// Tampering ANY field of any event MUST break VerifyAuditChain
		idx := rapid.IntRange(0, len(allChrono)-1).Draw(t, "tamperIdx")
		tampered := make([]AuditEvent, len(allChrono))
		copy(tampered, allChrono)
		tampered[idx].Actor += "-tampered"
		if err := VerifyAuditChain(tampered); err == nil {
			t.Fatalf("L1 VerifyAuditChain failed to detect actor tampering at idx=%d", idx)
		}
	})
}

func TestOracleSecurity_CSVInjectionAndAuthHelpers(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		// L2: OWASP CSV injection vectors (including leading spaces/tabs/CR/LF before formula trigger)
		ws := rapid.SampledFrom([]string{"", " ", "  ", "\t", "\r", "\n", " \t\r\n", "  \r", "\r\n"}).Draw(t, "ws")
		trig := rapid.SampledFrom([]string{"=", "+", "-", "@"}).Draw(t, "trig")
		rest := rapid.SampledFrom([]string{"1+1", "CMD|' /C calc'!A0", "SUM(A1:A10)", ""}).Draw(t, "rest")
		dangerous := ws + trig + rest

		out := sanitizeCSVCell(dangerous)
		if !strings.HasPrefix(out, "'") {
			t.Fatalf("L2 CSV injection vector NOT neutralized: in=%q out=%q", dangerous, out)
		}

		// Leading control chars (\t, \r, \n) with non-trigger text must also be neutralized
		ctrl := rapid.SampledFrom([]string{"\t", "\r", "\n"}).Draw(t, "ctrl")
		ctrlCell := ctrl + "normal-text"
		if got := sanitizeCSVCell(ctrlCell); !strings.HasPrefix(got, "'") {
			t.Fatalf("L2 leading control char NOT neutralized: in=%q out=%q", ctrlCell, got)
		}

		// Safe normal cells must remain untouched
		safe := rapid.SampledFrom([]string{"", "   ", "payments-api", "12.34", "java 21.0.2", "CVE-2026-0001"}).Draw(t, "safe")
		if got := sanitizeCSVCell(safe); got != safe {
			t.Fatalf("L2 safe cell mutated: in=%q out=%q", safe, got)
		}
	})

	// L3: Session token signing/verification & multi-hop X-Forwarded-Proto
	rapid.Check(t, func(t *rapid.T) {
		am := NewAuthManager(GoogleAuthConfig{
			ClientID:      "cid",
			ClientSecret:  "csec",
			SessionSecret: "test-secret-" + fmt.Sprintf("%d", rapid.IntRange(1, 9999).Draw(t, "sec")),
		})

		email := rapid.SampledFrom([]string{"", "   ", "alice@example.org", "bob@corp.io"}).Draw(t, "email")
		expired := rapid.Bool().Draw(t, "expired")
		exp := time.Now().UTC().Add(time.Hour).Unix()
		if expired {
			exp = time.Now().UTC().Add(-time.Hour).Unix()
		}
		tok := am.signSessionToken(SessionUser{Email: email, Name: "User", Domain: "example.org", Exp: exp})
		got := am.verifySessionToken(tok)

		if strings.TrimSpace(email) == "" || expired {
			if got != nil {
				t.Fatalf("L3 invalid/expired token accepted: email=%q expired=%v got=%+v", email, expired, got)
			}
		} else {
			if got == nil || got.Email != email {
				t.Fatalf("L3 valid token rejected: email=%q got=%+v", email, got)
			}
			// Flipping last byte of signature MUST fail verification
			badTok := tok[:len(tok)-1] + string(tok[len(tok)-1]^1)
			if am.verifySessionToken(badTok) != nil {
				t.Fatalf("L3 tampered signature accepted for %q", email)
			}
		}

		// Multi-hop X-Forwarded-Proto
		xfp := rapid.SampledFrom([]string{"https", "HTTPS", "https, http", " https , http ", "http", "http, https", ""}).Draw(t, "xfp")
		req := httptest.NewRequest(http.MethodGet, "/auth/google/login", nil)
		req.Host = "karon.example.org"
		if xfp != "" {
			req.Header.Set("X-Forwarded-Proto", xfp)
		}
		firstHop := strings.ToLower(strings.TrimSpace(strings.Split(xfp, ",")[0]))
		wantHTTPS := firstHop == "https"
		if isSecureRequest(req) != wantHTTPS {
			t.Fatalf("L3 isSecureRequest(X-Forwarded-Proto=%q)=%v want=%v", xfp, isSecureRequest(req), wantHTTPS)
		}
		redir := am.resolveRedirectURL(req)
		if wantHTTPS && !strings.HasPrefix(redir, "https://") {
			t.Fatalf("L3 resolveRedirectURL(X-Forwarded-Proto=%q)=%q want https://", xfp, redir)
		}
		if !wantHTTPS && !strings.HasPrefix(redir, "http://") {
			t.Fatalf("L3 resolveRedirectURL(X-Forwarded-Proto=%q)=%q want http://", xfp, redir)
		}
	})
}
