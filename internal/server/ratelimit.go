package server

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	maxTrackedRateLimitIPs = 2048
	maxConcurrentIngests   = 32
)

type tokenBucket struct {
	tokens   float64
	lastSeen time.Time
}

// ipRateLimiter is a zero-dependency bounded per-IP token bucket rate limiter.
type ipRateLimiter struct {
	mu      sync.Mutex
	rate    float64 // tokens per second
	burst   float64
	buckets map[string]*tokenBucket
}

func newIPRateLimiter(ratePerSec, burst float64) *ipRateLimiter {
	return &ipRateLimiter{
		rate:    ratePerSec,
		burst:   burst,
		buckets: make(map[string]*tokenBucket),
	}
}

func (l *ipRateLimiter) Allow(ip string) bool {
	if l == nil {
		return true
	}
	if l.burst < 1.0 {
		return false
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.buckets) >= maxTrackedRateLimitIPs {
		// Evict stale buckets (>5m idle) or reset if flooded by spoofed IPs
		for k, b := range l.buckets {
			if now.Sub(b.lastSeen) > 5*time.Minute {
				delete(l.buckets, k)
			}
		}
		if len(l.buckets) >= maxTrackedRateLimitIPs {
			l.buckets = make(map[string]*tokenBucket)
		}
	}

	b, ok := l.buckets[ip]
	if !ok {
		l.buckets[ip] = &tokenBucket{tokens: l.burst - 1, lastSeen: now}
		return true
	}
	elapsed := now.Sub(b.lastSeen).Seconds()
	b.lastSeen = now
	if elapsed > 0 && l.rate > 0 {
		b.tokens += elapsed * l.rate
	}
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

// verifyMutationCSRF provides defense-in-depth CSRF protection on browser cookie-authenticated
// mutating HTTP requests (POST/PUT/PATCH/DELETE) alongside SameSite=Lax cookies.
// Requests using explicit Bearer tokens or without a browser session cookie are unaffected.
func verifyMutationCSRF(r *http.Request, corsOrigin string) error {
	if r == nil {
		return nil
	}
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return nil
	}
	// Only enforce browser CSRF checks when a browser session cookie is attached (not pure Bearer/mTLS API clients)
	if _, err := r.Cookie(sessionCookieName); err != nil {
		return nil
	}
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return nil
	}

	sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	origin := strings.TrimSpace(r.Header.Get("Origin"))

	// 1. Explicitly configured non-wildcard CORSOrigin permits matching cross-origin SPA requests
	// even when modern browsers send Sec-Fetch-Site: cross-site or same-site.
	if origin != "" && originMatchesExplicitCORS(origin, corsOrigin) {
		return nil
	}

	// 2. Modern Fetch Metadata header check (Chrome/Firefox/Safari/Edge)
	if sfs != "" && sfs != "same-origin" && sfs != "none" {
		return fmt.Errorf("cross-site browser mutation blocked (Sec-Fetch-Site=%s)", sfs)
	}

	// 3. Origin header check against request Host (normalizing default :80 / :443 ports and rejecting userinfo/paths)
	if origin != "" {
		u, ok := parseStrictOrigin(origin, false)
		if !ok || !hostsMatchForScheme(u.Host, r.Host, strings.ToLower(u.Scheme)) {
			return fmt.Errorf("cross-origin browser mutation blocked (origin=%s host=%s)", origin, r.Host)
		}
		return nil
	}

	// 4. Fallback when both Sec-Fetch-Site and Origin are absent: validate Referer if present, else reject unless same-origin Fetch Metadata was supplied
	if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		u, err := url.Parse(ref)
		scheme := ""
		if u != nil {
			scheme = strings.ToLower(u.Scheme)
		}
		if err != nil || (scheme != "http" && scheme != "https") || u.User != nil || u.Hostname() == "" || !hostsMatchForScheme(u.Host, r.Host, scheme) {
			return fmt.Errorf("cross-origin browser mutation blocked (referer=%s host=%s)", ref, r.Host)
		}
		return nil
	}
	if sfs == "" {
		return fmt.Errorf("missing Origin/Sec-Fetch-Site/Referer header on cookie-authenticated mutation")
	}
	return nil
}

func parseStrictOrigin(raw string, allowTrailingSlash bool) (*url.URL, bool) {
	s := strings.TrimSpace(raw)
	if allowTrailingSlash {
		s = strings.TrimRight(s, "/")
	}
	u, err := url.Parse(s)
	if err != nil || u == nil {
		return nil, false
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.User != nil || u.Hostname() == "" {
		return nil, false
	}
	if u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, false
	}
	return u, true
}

func originMatchesExplicitCORS(originHeader, corsOrigin string) bool {
	cfg := strings.TrimSpace(corsOrigin)
	if cfg == "" || cfg == "*" {
		return false
	}
	ou, ok1 := parseStrictOrigin(originHeader, false)
	cu, ok2 := parseStrictOrigin(cfg, true)
	if !ok1 || !ok2 {
		return false
	}
	scheme := strings.ToLower(ou.Scheme)
	return strings.EqualFold(ou.Scheme, cu.Scheme) && hostsMatchForScheme(ou.Host, cu.Host, scheme)
}

func hostsMatchForScheme(a, b, scheme string) bool {
	return strings.EqualFold(normalizeHostPort(a, scheme), normalizeHostPort(b, scheme))
}

func normalizeHostPort(hostport, scheme string) string {
	hp := strings.TrimSpace(hostport)
	host, port, err := net.SplitHostPort(hp)
	if err != nil {
		return strings.ToLower(hp)
	}
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		if strings.Contains(host, ":") {
			return "[" + strings.ToLower(host) + "]"
		}
		return strings.ToLower(host)
	}
	return strings.ToLower(hp)
}
