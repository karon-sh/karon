package agent

import (
	"fmt"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

/*
Oracle: Git Provenance URL Sanitization & Web Server Root Config Parsers

Owns:
  - SanitizeRepoURL (internal/agent/provenance.go)
  - parseNginxRootFromConfig, parseApacheDocRootFromConfig (internal/agent/frontend.go)

Laws:
  L1 (Zero-credential leak in SanitizeRepoURL — SECURITY.md #2, provenance.go:282-315):
     For every repo URL format (https://user:pass@..., git+https://..., GIT+https://...,
     ssh://..., SCP user:pass@host:org/repo even when pass contains '@', github:org/repo
     with query/fragment tokens), SanitizeRepoURL NEVER leaks passwords, PATs, or query
     tokens, strips ".git" and "git+" (case-insensitive), and normalizes to clean https://.

  L2 (Nginx & Apache root directive parsing — frontend.go:307-327):
     parseNginxRootFromConfig and parseApacheDocRootFromConfig extract absolute POSIX or
     Windows paths whether unquoted, double-quoted, or single-quoted — including quoted
     paths containing spaces and inline blocks — while ignoring commented-out or relative paths.
*/

func TestOracleAgent_SanitizeRepoURL(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		secret := "sEcR3t" + rapid.StringMatching(`[A-Za-z0-9]{6,10}`).Draw(t, "secret")
		host := rapid.SampledFrom([]string{"github.com", "gitlab.com", "bitbucket.org"}).Draw(t, "host")
		org := rapid.SampledFrom([]string{"karon-sh", "acme-corp"}).Draw(t, "org")
		repo := rapid.SampledFrom([]string{"karon", "payments-api"}).Draw(t, "repo")
		gitSuf := rapid.SampledFrom([]string{"", ".git"}).Draw(t, "gitSuf")
		kind := rapid.IntRange(0, 6).Draw(t, "kind")

		var raw string
		wantHost := host
		switch kind {
		case 0: // https with user:pass
			raw = fmt.Sprintf("https://oauth2:%s@%s/%s/%s%s?access_token=%s#main", secret, host, org, repo, gitSuf, secret)
		case 1: // git+https (mixed case) with embedded token
			pref := rapid.SampledFrom([]string{"git+", "GIT+", "Git+"}).Draw(t, "gitPref")
			raw = fmt.Sprintf("%shttps://%s@%s/%s/%s%s", pref, secret, host, org, repo, gitSuf)
		case 2: // ssh:// URL with user:pass
			raw = fmt.Sprintf("ssh://git:%s@%s/%s/%s%s", secret, host, org, repo, gitSuf)
		case 3: // SCP-style with user:pass
			raw = fmt.Sprintf("oauth2:%s@%s:%s/%s%s", secret, host, org, repo, gitSuf)
		case 4: // SCP-style where password itself contains '@'
			raw = fmt.Sprintf("user:p@%s@%s:%s/%s%s", secret, host, org, repo, gitSuf)
		case 5: // github: shorthand with query token & fragment
			wantHost = "github.com"
			raw = fmt.Sprintf("github:%s/%s%s?access_token=%s#ref", org, repo, gitSuf, secret)
		case 6: // git:// scheme
			raw = fmt.Sprintf("git://%s/%s/%s%s", host, org, repo, gitSuf)
		}

		got := SanitizeRepoURL(raw)
		want := fmt.Sprintf("https://%s/%s/%s", wantHost, org, repo)
		if strings.Contains(got, secret) {
			t.Fatalf("L1 CRITICAL: SanitizeRepoURL(%q) leaked secret %q in %q", raw, secret, got)
		}
		if got != want {
			t.Fatalf("L1 SanitizeRepoURL(%q) = %q, want %q", raw, got, want)
		}
	})

	if SanitizeRepoURL("   ") != "" {
		t.Fatal("L1 blank input must return empty string")
	}
}

func TestOracleAgent_WebServerRootParsers(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		dir := rapid.SampledFrom([]string{
			"/var/www/html",
			"/srv/apps/my portal/dist",
			"/opt/nginx/static files",
			`C:\inetpub\wwwroot`,
			`C:\Program Files\My App\web`,
		}).Draw(t, "dir")
		hasSpace := strings.Contains(dir, " ")

		// Nginx: quoted (always valid, required if spaces) or unquoted (when no spaces)
		quote := rapid.SampledFrom([]string{`"`, `'`}).Draw(t, "q")
		var ngLine string
		if hasSpace || rapid.Bool().Draw(t, "quoteNg") {
			ngLine = fmt.Sprintf("# root /wrong/comment;\nserver {\n    root %s%s%s;\n}", quote, dir, quote)
		} else {
			ngLine = fmt.Sprintf("# root /wrong/comment;\nserver {\n    root %s;\n}", dir)
		}
		if got := parseNginxRootFromConfig(ngLine); got != dir {
			t.Fatalf("L2 parseNginxRootFromConfig(%q) = %q, want %q", ngLine, got, dir)
		}

		// Inline single-line nginx server block
		ngInline := fmt.Sprintf(`server { listen 80; root "%s"; }`, dir)
		if got := parseNginxRootFromConfig(ngInline); got != dir {
			t.Fatalf("L2 parseNginxRootFromConfig(inline %q) = %q, want %q", ngInline, got, dir)
		}

		// Apache DocumentRoot
		var apLine string
		if hasSpace || rapid.Bool().Draw(t, "quoteAp") {
			apLine = fmt.Sprintf("# DocumentRoot /wrong/comment\nDocumentRoot %s%s%s\n", quote, dir, quote)
		} else {
			apLine = fmt.Sprintf("# DocumentRoot /wrong/comment\nDocumentRoot %s\n", dir)
		}
		if got := parseApacheDocRootFromConfig(apLine); got != dir {
			t.Fatalf("L2 parseApacheDocRootFromConfig(%q) = %q, want %q", apLine, got, dir)
		}
	})

	// Relative paths must be ignored
	if got := parseNginxRootFromConfig("root relative/html;"); got != "" {
		t.Fatalf("L2 relative nginx root should return empty, got %q", got)
	}
	if got := parseApacheDocRootFromConfig("DocumentRoot relative/html"); got != "" {
		t.Fatalf("L2 relative apache root should return empty, got %q", got)
	}
}
