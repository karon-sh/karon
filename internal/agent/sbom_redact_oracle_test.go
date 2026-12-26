package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

/*
Oracle: Agent SBOM manifest extractors & On-Host Secret Redaction

Owns:
  - npmPURL, extractPackageJSON, extractRequirementsTxt, extractPomXML, extractGoMod (internal/agent/sbom.go)
  - RedactCmdline, RedactCmdlineWithCount (internal/agent/redact.go)

Laws:
  L1 (npm PURL encoding — GEMINI.md Invariant #4, internal/agent/GEMINI.md):
     For every scoped npm package "@scope/name" and version, npmPURL percent-encodes "@"
     as "%40" ("pkg:npm/%40scope/name@ver") with no raw "@" before the version separator.

  L2 (extractPackageJSON version hygiene — internal/agent/sbom.go:540-570):
     Accepts valid semver versions (including prereleases like "1.0.0-next.1" or
     "2.0.0-experimental.4"), rejects wildcards ("*", "1.x", "1.2.X"), dist-tags ("latest"),
     and file/git/workspace/npm-alias specifiers; emitted PURLs never contain whitespace.

  L3 (extractRequirementsTxt PEP 508 extras — internal/agent/sbom.go:29, 572-603):
     Extracts both "pkg==ver" and "pkg[extra1,extra2]==ver" lines, lowercases package names,
     and skips blank, comment, and option ("-...") lines.

  L4 (extractPomXML whitespace & placeholder hygiene — internal/agent/sbom.go:605-639):
     Trims whitespace/newlines from groupId, artifactId, and version, skips "${...}"
     placeholders even when padded with whitespace, and emits whitespace-free Maven PURLs.

  L5 (extractGoMod require parsing — internal/agent/sbom.go:670-718):
     Extracts dependencies from single-line require, "require (", and "require(" blocks,
     stripping inline "//" comments and emitting "pkg:golang/<mod>@v<ver>".

  L6 (Zero-secret redaction completeness & idempotency — SECURITY.md #2, redact.go):
     For every command line carrying credentials (URL user:pass, token URL, query secret,
     Auth/API-Key header, KV secret, long/short secret flags including MySQL "-p<pass>",
     and raw JWT/AWS/GitHub/Slack/GCP/PEM keys), RedactCmdlineWithCount hides every secret,
     returns count >= 1, is string-idempotent (RedactCmdline(out) == out), and reports
     count == 0 when run a second time on the already-redacted output.
*/

func TestOracleAgent_SBOMExtractors(t *testing.T) {
	dir := t.TempDir()

	// L1: npmPURL encoding
	rapid.Check(t, func(t *rapid.T) {
		scope := rapid.SampledFrom([]string{"nestjs", "babel", "types", "karon-sh"}).Draw(t, "scope")
		name := rapid.SampledFrom([]string{"core", "node", "lodash", "react-dom"}).Draw(t, "name")
		ver := rapid.SampledFrom([]string{"1.0.0", "10.3.1", "2.0.0-next.1"}).Draw(t, "ver")

		scoped := npmPURL("@"+scope+"/"+name, ver)
		wantScoped := fmt.Sprintf("pkg:npm/%%40%s/%s@%s", scope, name, ver)
		if scoped != wantScoped {
			t.Fatalf("L1 scoped npmPURL got %q want %q", scoped, wantScoped)
		}
		if strings.Count(scoped, "@") != 1 {
			t.Fatalf("L1 scoped npmPURL has unencoded @: %q", scoped)
		}

		unscoped := npmPURL(name, ver)
		wantUnscoped := fmt.Sprintf("pkg:npm/%s@%s", name, ver)
		if unscoped != wantUnscoped {
			t.Fatalf("L1 unscoped npmPURL got %q want %q", unscoped, wantUnscoped)
		}
	})

	// L2: extractPackageJSON
	rapid.Check(t, func(t *rapid.T) {
		validSpec := rapid.SampledFrom([]string{
			"^1.2.3", "~4.17.21", ">=1.0.0", "1.0.0-next.1", "^2.0.0-experimental.4", "18.2.0-rc.1", "v3.1.4",
		}).Draw(t, "validSpec")
		invalidSpec := rapid.SampledFrom([]string{
			"*", "1.x", "1.2.X", "latest", "next", "file:../local", "git+https://github.com/org/repo.git", "workspace:*", "npm:other@1.0.0", ">=1.0.0 <2.0.0",
		}).Draw(t, "invalidSpec")

		p := filepath.Join(dir, "package.json")
		body := fmt.Sprintf(`{"dependencies":{"@scope/good":%q,"bad-pkg":%q}}`, validSpec, invalidSpec)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		comps := extractPackageJSON(p, dir)
		if len(comps) != 1 {
			t.Fatalf("L2 expected exactly 1 component for valid=%q invalid=%q, got %d: %+v", validSpec, invalidSpec, len(comps), comps)
		}
		if comps[0].Name != "@scope/good" || strings.ContainsAny(comps[0].PURL, " \t\n\r") || !strings.HasPrefix(comps[0].PURL, "pkg:npm/%40scope/good@") {
			t.Fatalf("L2 unexpected component: %+v", comps[0])
		}
	})

	// L3: extractRequirementsTxt with PEP 508 extras
	rapid.Check(t, func(t *rapid.T) {
		pkg := rapid.SampledFrom([]string{"uvicorn", "FastAPI", "requests", "celery-worker", "pydantic_core"}).Draw(t, "pkg")
		extras := rapid.SampledFrom([]string{"", "[standard]", "[security,socks]", "[all]"}).Draw(t, "extras")
		ver := rapid.SampledFrom([]string{"0.30.0", "2.31.0", "1.0.0rc1", "3.2.1+local"}).Draw(t, "ver")

		p := filepath.Join(dir, "requirements.txt")
		content := fmt.Sprintf("# comment\n-r base.txt\n%s%s==%s ; python_version >= \"3.8\"\n", pkg, extras, ver)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		comps := extractRequirementsTxt(p, dir)
		if len(comps) != 1 {
			t.Fatalf("L3 failed to extract %q%s==%s: got %+v", pkg, extras, ver, comps)
		}
		wantName := strings.ToLower(pkg)
		if comps[0].Name != wantName || comps[0].Version != ver || comps[0].PURL != fmt.Sprintf("pkg:pypi/%s@%s", wantName, ver) {
			t.Fatalf("L3 unexpected component for %s%s==%s: %+v", pkg, extras, ver, comps[0])
		}
	})

	// L4: extractPomXML with whitespace & ${property}
	rapid.Check(t, func(t *rapid.T) {
		pad := rapid.SampledFrom([]string{"", " ", "\n\t  "}).Draw(t, "pad")
		grp := "org.apache.logging.log4j"
		art := "log4j-core"
		ver := "2.17.2"
		p := filepath.Join(dir, "pom.xml")
		xmlBody := fmt.Sprintf(`<project><dependencies>
			<dependency><groupId>%s%s%s</groupId><artifactId>%s%s%s</artifactId><version>%s%s%s</version></dependency>
			<dependency><groupId>com.example</groupId><artifactId>skip-prop</artifactId><version>%s${my.ver}%s</version></dependency>
			<dependency><groupId>  </groupId><artifactId>no-group</artifactId><version>1.0.0</version></dependency>
			<dependency><groupId>com.example</groupId><artifactId>  </artifactId><version>1.0.0</version></dependency>
			<dependency><groupId>com.example</groupId><artifactId>no-ver</artifactId><version>  </version></dependency>
		</dependencies></project>`, pad, grp, pad, pad, art, pad, pad, ver, pad, pad, pad)
		if err := os.WriteFile(p, []byte(xmlBody), 0o600); err != nil {
			t.Fatal(err)
		}
		comps := extractPomXML(p, dir)
		if len(comps) != 1 {
			t.Fatalf("L4 expected 1 maven component (skipping padded ${my.ver}), got %d: %+v", len(comps), comps)
		}
		wantPURL := fmt.Sprintf("pkg:maven/%s/%s@%s", grp, art, ver)
		if comps[0].Group != grp || comps[0].Name != grp+":"+art || comps[0].Version != ver || comps[0].PURL != wantPURL {
			t.Fatalf("L4 corrupted maven component (pad=%q): %+v", pad, comps[0])
		}
	})

	// L5: extractGoMod with "require (" and "require("
	rapid.Check(t, func(t *rapid.T) {
		reqHeader := rapid.SampledFrom([]string{"require (", "require(", "require\t("}).Draw(t, "reqHeader")
		mod := rapid.SampledFrom([]string{"github.com/google/uuid", "golang.org/x/sync", "pgregory.net/rapid"}).Draw(t, "mod")
		ver := rapid.SampledFrom([]string{"1.6.0", "0.24.0", "1.3.0"}).Draw(t, "ver")

		p := filepath.Join(dir, "go.mod")
		body := fmt.Sprintf("module example.com/test\n\ngo 1.26.0\n\n%s\n\t%s v%s // indirect\n)\n", reqHeader, mod, ver)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		comps := extractGoMod(p, dir)
		if len(comps) != 1 {
			t.Fatalf("L5 extractGoMod missed %q block: got %+v", reqHeader, comps)
		}
		if comps[0].Name != mod || comps[0].Version != ver || comps[0].PURL != fmt.Sprintf("pkg:golang/%s@v%s", mod, ver) {
			t.Fatalf("L5 unexpected go.mod component: %+v", comps[0])
		}
	})
}

func TestOracleAgent_SecretRedaction(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		tok := "sEcR3tVal" + rapid.StringMatching(`[A-Za-z0-9]{6,12}`).Draw(t, "tok")
		kind := rapid.IntRange(0, 10).Draw(t, "kind")

		var cmd string
		switch kind {
		case 0:
			cmd = "node app.js --db postgres://admin:" + tok + "@db.internal:5432/orders"
		case 1:
			cmd = "git clone https://ghp_" + tok + "0123456789@github.com/org/repo"
		case 2:
			cmd = "curl https://api.internal/v1?access_token=" + tok + "&page=1"
		case 3:
			cmd = `curl -H "Authorization: Bearer ` + tok + `" https://api.internal`
		case 4:
			cmd = "java -Dspring.datasource.password=" + tok + " -jar app.jar"
		case 5:
			cmd = "karon-agent --zosmf-password " + tok + " --once"
		case 6:
			cmd = "mysql -u appuser -p" + tok + " prod_db"
		case 7:
			cmd = "redis-cli -a " + tok + " ping"
		case 8:
			cmd = "app eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0." + tok + "abcdef"
		case 9:
			cmd = "aws AKIAIOSFODNN7EXAMPLE s3 ls"
			tok = "AKIAIOSFODNN7EXAMPLE"
		case 10:
			cmd = "curl xoxb-1234567890-" + tok
		}

		out, cnt := RedactCmdlineWithCount(cmd)
		if cnt < 1 {
			t.Fatalf("L6 expected count >= 1 for kind=%d cmd=%q, got count=0 out=%q", kind, cmd, out)
		}
		if strings.Contains(out, tok) {
			t.Fatalf("L6 secret leaked! kind=%d secret=%q out=%q", kind, tok, out)
		}

		// L6: Second pass on already-redacted output must be string-idempotent AND report count == 0!
		out2, cnt2 := RedactCmdlineWithCount(out)
		if out2 != out {
			t.Fatalf("L6 not idempotent on string: 1st=%q 2nd=%q", out, out2)
		}
		if cnt2 != 0 {
			t.Fatalf("L6 already-redacted output re-counted %d secrets (expected 0): out=%q", cnt2, out)
		}
	})

	// Harmless commands remain unchanged with count == 0
	for _, safe := range []string{
		"",
		"   ",
		"python3 -m uvicorn app.main:app --host 0.0.0.0 --port 8000",
		"/usr/bin/java -Xmx512m -jar /opt/app/service.jar --env prod",
	} {
		if out, cnt := RedactCmdlineWithCount(safe); out != safe || cnt != 0 {
			t.Fatalf("L6 false positive on safe cmd %q: out=%q cnt=%d", safe, out, cnt)
		}
	}
}
