package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/karon-sh/karon/internal/model"
	"pgregory.net/rapid"
)

// assertPURLHygiene enforces CycloneDX 1.5 PURL invariants across all native SBOM extractors:
//   - non-empty Name, Version, and PURL
//   - PURL starts with "pkg:"
//   - zero whitespace or control characters in Name, Version, or PURL
//   - valid UTF-8
//   - scoped npm packages encode "@" as "%40" with exactly one "@" version separator
func assertPURLHygiene(rt *rapid.T, comps []model.CycloneDXComponent, contextLabel string) {
	for _, c := range comps {
		if strings.TrimSpace(c.Name) == "" || strings.TrimSpace(c.Version) == "" {
			rt.Fatalf("[%s] emitted component with empty name or version: %+v", contextLabel, c)
		}
		if !strings.HasPrefix(c.PURL, "pkg:") {
			rt.Fatalf("[%s] emitted non-PURL %q for %+v", contextLabel, c.PURL, c)
		}
		if !utf8.ValidString(c.PURL) {
			rt.Fatalf("[%s] emitted invalid UTF-8 PURL %q", contextLabel, c.PURL)
		}
		for _, r := range c.PURL {
			if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) || unicode.IsControl(r) {
				rt.Fatalf("[%s] PURL contains whitespace/control rune %q: %q", contextLabel, r, c.PURL)
			}
		}
		if strings.HasPrefix(c.PURL, "pkg:npm/") && strings.HasPrefix(c.Name, "@") {
			if !strings.HasPrefix(c.PURL, "pkg:npm/%40") {
				rt.Fatalf("[%s] scoped npm PURL missing %%40 encoding: %q", contextLabel, c.PURL)
			}
			if strings.Count(c.PURL, "@") != 1 {
				rt.Fatalf("[%s] scoped npm PURL must have exactly one '@' version separator: %q", contextLabel, c.PURL)
			}
		}
	}
}

// =============================================================================
// 3a. On-Host Secret Redaction — Unbounded Generative Property-Based Tests
// =============================================================================

func TestPBT_RedactCmdline_MultiSecretShellQuotedAndPreservation(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		// Unbounded non-secret flags & paths that MUST survive redaction untouched.
		safeBin := rapid.StringMatching(`/[a-z]{2,8}/[a-z]{2,8}/[a-z0-9]{2,10}`).Draw(rt, "safeBin")
		safeFlag := rapid.StringMatching(`--[a-z]{3,8}`).Filter(func(s string) bool {
			low := strings.ToLower(s)
			for _, kw := range []string{"pass", "pwd", "sec", "tok", "key", "auth", "bear", "cred", "user"} {
				if strings.Contains(low, kw) {
					return false
				}
			}
			return true
		}).Draw(rt, "safeFlag")
		safeVal := rapid.StringMatching(`[a-z0-9]{3,10}`).Draw(rt, "safeVal")
		safePath := rapid.StringMatching(`/srv/[a-z0-9]{3,8}/[a-z0-9]{3,8}\.js`).Draw(rt, "safePath")

		numSecrets := rapid.IntRange(1, 5).Draw(rt, "numSecrets")
		parts := []string{safeBin, safePath, safeFlag, safeVal}
		var injectedSecrets []string

		for i := 0; i < numSecrets; i++ {
			// Unique high-entropy marker avoids accidental collision with safe tokens or "REDACTED".
			sec := "KRNSEC" + rapid.StringMatching(`[A-Za-z0-9]{8,16}`).Draw(rt, fmt.Sprintf("sec_%d", i))
			kind := rapid.IntRange(0, 12).Draw(rt, fmt.Sprintf("kind_%d", i))

			switch kind {
			case 0: // URL user:pass@host
				scheme := rapid.SampledFrom([]string{"postgres", "mysql", "redis", "amqp", "https"}).Draw(rt, "scheme")
				user := rapid.StringMatching(`[a-z]{3,8}`).Draw(rt, "user")
				parts = append(parts, fmt.Sprintf("%s://%s:%s@db.internal:5432/app", scheme, user, sec))
				injectedSecrets = append(injectedSecrets, sec)
			case 1: // URL password-only (:pass@host)
				parts = append(parts, fmt.Sprintf("redis://:%s@cache.internal:6379/0", sec))
				injectedSecrets = append(injectedSecrets, sec)
			case 2: // Query param secret
				param := rapid.SampledFrom([]string{"sig", "access_token", "api_key", "token", "secret", "password", "auth", "key"}).Draw(rt, "qparam")
				parts = append(parts, fmt.Sprintf("https://api.internal/v1?page=2&%s=%s&limit=10", param, sec))
				injectedSecrets = append(injectedSecrets, sec)
			case 3: // Authorization Bearer/Basic/X-API-Key header (quoted or unquoted)
				hdr := rapid.SampledFrom([]string{"Authorization: Bearer", "Authorization: Basic", "X-API-Key:", "Api-Token:", "DD-API-KEY:"}).Draw(rt, "hdr")
				quote := rapid.SampledFrom([]string{`"`, `'`, ""}).Draw(rt, "hdrQuote")
				if quote == "" {
					parts = append(parts, fmt.Sprintf("%s %s", hdr, sec))
				} else {
					parts = append(parts, fmt.Sprintf("%s %s%s%s", hdr, quote, sec, quote))
				}
				injectedSecrets = append(injectedSecrets, sec)
			case 4: // --password=... or -Djavax...password=... (shell-quoted with spaces or bare)
				keyName := rapid.SampledFrom([]string{"--password", "--client-secret", "-Dspring.datasource.password", "API_KEY", "--passphrase"}).Draw(rt, "kvKey")
				if rapid.Bool().Draw(rt, "kvQuoted") {
					q := rapid.SampledFrom([]string{`"`, `'`}).Draw(rt, "kvQ")
					parts = append(parts, fmt.Sprintf("%s=%s%s extra%s", keyName, q, sec, q))
				} else {
					parts = append(parts, fmt.Sprintf("%s=%s", keyName, sec))
				}
				injectedSecrets = append(injectedSecrets, sec)
			case 5: // Space-separated secret flag (shell-quoted or bare)
				fl := rapid.SampledFrom([]string{"--db-password", "--api-key", "--access-token", "--client-secret"}).Draw(rt, "fl")
				if rapid.Bool().Draw(rt, "flQuoted") {
					q := rapid.SampledFrom([]string{`"`, `'`}).Draw(rt, "flQ")
					parts = append(parts, fmt.Sprintf("%s %s%s more%s", fl, q, sec, q))
				} else {
					parts = append(parts, fmt.Sprintf("%s %s", fl, sec))
				}
				injectedSecrets = append(injectedSecrets, sec)
			case 6: // MySQL/MariaDB attached -p<pass>
				dbCmd := rapid.SampledFrom([]string{"mysql", "mysqldump", "mariadb"}).Draw(rt, "dbCmd")
				parts = append(parts, fmt.Sprintf("%s -h db.internal -p%s", dbCmd, sec))
				injectedSecrets = append(injectedSecrets, sec)
			case 7: // Raw JWT
				jwt := "eyJ" + rapid.StringMatching(`[A-Za-z0-9_\-]{12,18}`).Draw(rt, "jwtH") +
					".eyJ" + rapid.StringMatching(`[A-Za-z0-9_\-]{12,18}`).Draw(rt, "jwtP") +
					"." + sec
				parts = append(parts, jwt)
				injectedSecrets = append(injectedSecrets, sec)
			case 8: // Raw AWS Access Key ID
				awsKey := rapid.SampledFrom([]string{"AKIA", "ASIA"}).Draw(rt, "awsPref") +
					rapid.StringMatching(`[0-9A-Z]{16}`).Draw(rt, "awsBody")
				parts = append(parts, awsKey)
				injectedSecrets = append(injectedSecrets, awsKey)
			case 9: // Raw GitHub / GitLab token
				ghTok := "ghp_" + sec + rapid.StringMatching(`[A-Za-z0-9]{12,16}`).Draw(rt, "ghTail")
				parts = append(parts, ghTok)
				injectedSecrets = append(injectedSecrets, sec)
			case 10: // Raw Slack token
				slkTok := "xoxb-" + rapid.StringMatching(`[0-9]{10}`).Draw(rt, "slkNum") + "-" + sec
				parts = append(parts, slkTok)
				injectedSecrets = append(injectedSecrets, sec)
			case 11: // Raw GCP API key
				gcpKey := "AIza" + rapid.StringMatching(`[0-9A-Za-z_\-]{35}`).Draw(rt, "gcpBody")
				parts = append(parts, gcpKey)
				injectedSecrets = append(injectedSecrets, gcpKey)
			case 12: // PEM private key
				pemKey := fmt.Sprintf("-----BEGIN EC PRIVATE KEY-----\n%s\n-----END EC PRIVATE KEY-----", sec)
				parts = append(parts, pemKey)
				injectedSecrets = append(injectedSecrets, sec)
			}
		}

		cmdline := strings.Join(parts, " ")
		out, count := RedactCmdlineWithCount(cmdline)

		// 1. Valid UTF-8
		if !utf8.ValidString(out) {
			rt.Fatalf("RedactCmdline produced invalid UTF-8: %q", out)
		}
		// 2. Count >= 1 and EVERY generated secret is absent from output
		if count < 1 {
			rt.Fatalf("expected count >= 1 for multi-secret cmdline %q, got 0 (out=%q)", cmdline, out)
		}
		for _, sec := range injectedSecrets {
			if strings.Contains(out, sec) {
				rt.Fatalf("SECRET LEAKED: %q found in redacted output %q (orig=%q)", sec, out, cmdline)
			}
		}
		// 3. Strictly idempotent & second pass reports count == 0
		out2, count2 := RedactCmdlineWithCount(out)
		if out2 != out {
			rt.Fatalf("RedactCmdline not idempotent:\n1st: %q\n2nd: %q", out, out2)
		}
		if count2 != 0 {
			rt.Fatalf("second pass reported count=%d (want 0) on %q", count2, out)
		}
		if RedactCmdline(out) != out {
			rt.Fatalf("RedactCmdline wrapper not idempotent on %q", out)
		}
		// 4. Non-secret alphanumeric flags & paths preserved unmodified
		for _, keep := range []string{safeBin, safePath, safeFlag + " " + safeVal} {
			if !strings.Contains(out, keep) {
				rt.Fatalf("safe token %q corrupted in output %q (orig=%q)", keep, out, cmdline)
			}
		}
	})
}

func TestPBT_RedactCmdline_ArbitraryUTF8Idempotency(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		s := rapid.String().Draw(rt, "utf8")
		out1, _ := RedactCmdlineWithCount(s)
		if !utf8.ValidString(out1) {
			rt.Fatalf("output is not valid UTF-8 for input %q", s)
		}
		out2, cnt2 := RedactCmdlineWithCount(out1)
		if out2 != out1 {
			rt.Fatalf("arbitrary UTF-8 redaction not idempotent:\nin:  %q\n1st: %q\n2nd: %q", s, out1, out2)
		}
		if cnt2 != 0 {
			rt.Fatalf("arbitrary UTF-8 second pass count=%d (want 0) on %q", cnt2, out1)
		}
	})
}

// =============================================================================
// 3b. SBOM Extractors & PURL Hygiene — Unbounded Generative PBT
// =============================================================================

func TestPBT_SBOM_NpmPURL(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		scope := rapid.StringMatching(`[a-z0-9][a-z0-9._\-]{0,20}`).Draw(rt, "scope")
		pkg := rapid.StringMatching(`[a-z0-9][a-z0-9._\-]{0,24}`).Draw(rt, "pkg")
		ver := rapid.StringMatching(`[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(-[a-z0-9.]{1,10})?`).Draw(rt, "ver")

		scoped := npmPURL("@"+scope+"/"+pkg, ver)
		if !strings.HasPrefix(scoped, "pkg:npm/%40"+scope+"/"+pkg+"@") {
			rt.Fatalf("scoped npmPURL malformed: %q", scoped)
		}
		if strings.Count(scoped, "@") != 1 {
			rt.Fatalf("scoped npmPURL must have exactly one '@': %q", scoped)
		}
		for _, r := range scoped {
			if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) || unicode.IsControl(r) {
				rt.Fatalf("scoped npmPURL has whitespace/control char: %q", scoped)
			}
		}

		unscoped := npmPURL(pkg, ver)
		if unscoped != "pkg:npm/"+pkg+"@"+ver || strings.Count(unscoped, "@") != 1 {
			rt.Fatalf("unscoped npmPURL malformed: %q", unscoped)
		}
	})
}

func TestPBT_SBOM_StructuredExtractorsPURLHygiene(t *testing.T) {
	dir := t.TempDir()

	// 1. extractPackageJSON & extractPackageLock with mixed valid + adversarial entries
	rapid.Check(t, func(rt *rapid.T) {
		scope := rapid.StringMatching(`[a-z0-9][a-z0-9\-]{0,12}`).Draw(rt, "scope")
		pkg := rapid.StringMatching(`[a-z0-9][a-z0-9._\-]{0,16}`).Draw(rt, "pkg")
		ver := rapid.StringMatching(`[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}`).Draw(rt, "ver")
		prefix := rapid.SampledFrom([]string{"", "^", "~", ">=", "v"}).Draw(rt, "prefix")
		badName := rapid.SampledFrom([]string{"", " ", "bad pkg", "tab\tname", "@scope/", "@", "a@b", "ctrl\x07name"}).Draw(rt, "badName")
		badPkgVer := rapid.SampledFrom([]string{"", " ", "1.0\n0", "1.0 0", "1.0\x00.0", "latest", "*"}).Draw(rt, "badPkgVer")
		badLockVer := rapid.SampledFrom([]string{"", " ", "1.0\n0", "1.0 0", "1.0\x00.0", "1.0@bad"}).Draw(rt, "badLockVer")

		// package.json
		deps := map[string]string{
			"@" + scope + "/" + pkg: prefix + ver,
			pkg:                     prefix + ver,
			badName:                 ver,
			"bad-ver-pkg":           badPkgVer,
		}
		rawPkg, _ := json.Marshal(map[string]any{"dependencies": deps})
		pkgPath := filepath.Join(dir, "package.json")
		if err := os.WriteFile(pkgPath, rawPkg, 0o600); err != nil {
			rt.Fatal(err)
		}
		comps := extractPackageJSON(pkgPath, dir)
		assertPURLHygiene(rt, comps, "extractPackageJSON")
		if len(comps) != 2 {
			rt.Fatalf("extractPackageJSON expected 2 clean comps, got %d: %+v", len(comps), comps)
		}

		// package-lock.json
		lockObj := map[string]any{
			"packages": map[string]any{
				"":                                   map[string]string{"version": "1.0.0"},
				"node_modules/@" + scope + "/" + pkg: map[string]string{"version": ver, "license": "MIT"},
				"node_modules/" + badName:            map[string]string{"version": ver},
				"node_modules/bad-ver":               map[string]string{"version": badLockVer},
			},
		}
		rawLock, _ := json.Marshal(lockObj)
		lockPath := filepath.Join(dir, "package-lock.json")
		if err := os.WriteFile(lockPath, rawLock, 0o600); err != nil {
			rt.Fatal(err)
		}
		lockComps := extractPackageLock(lockPath, dir)
		assertPURLHygiene(rt, lockComps, "extractPackageLock")
		if len(lockComps) != 1 {
			rt.Fatalf("extractPackageLock expected 1 clean comp, got %d: %+v", len(lockComps), lockComps)
		}
	})

	// 2. extractRequirementsTxt, extractPomXML, extractGoMod
	rapid.Check(t, func(rt *rapid.T) {
		pyPkg := rapid.StringMatching(`[A-Za-z][A-Za-z0-9_.\-]{0,16}`).Draw(rt, "pyPkg")
		pyVer := rapid.StringMatching(`[0-9]{1,2}\.[0-9]{1,2}(\.[0-9]{1,2})?`).Draw(rt, "pyVer")
		reqPath := filepath.Join(dir, "requirements.txt")
		reqBody := fmt.Sprintf("# header\n-r other.txt\n%s[extra]==%s\n%s\n", pyPkg, pyVer, rapid.String().Draw(rt, "reqNoise"))
		_ = os.WriteFile(reqPath, []byte(reqBody), 0o600)
		assertPURLHygiene(rt, extractRequirementsTxt(reqPath, dir), "extractRequirementsTxt")

		grp := rapid.StringMatching(`[a-z][a-z0-9.]{1,16}`).Draw(rt, "grp")
		art := rapid.StringMatching(`[a-z][a-z0-9\-]{1,16}`).Draw(rt, "art")
		mver := rapid.StringMatching(`[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}`).Draw(rt, "mver")
		pomPath := filepath.Join(dir, "pom.xml")
		pomBody := fmt.Sprintf(`<project><dependencies>
			<dependency><groupId>%s</groupId><artifactId>%s</artifactId><version>%s</version></dependency>
			<dependency><groupId>bad group</groupId><artifactId>art</artifactId><version>1.0.0</version></dependency>
			<dependency><groupId>com.ok</groupId><artifactId>art</artifactId><version>1.0&#x09;.0</version></dependency>
			<dependency><groupId>com.ok</groupId><artifactId>prop</artifactId><version>${proj.ver}</version></dependency>
		</dependencies></project>`, grp, art, mver)
		_ = os.WriteFile(pomPath, []byte(pomBody), 0o600)
		pomComps := extractPomXML(pomPath, dir)
		assertPURLHygiene(rt, pomComps, "extractPomXML")
		if len(pomComps) != 1 {
			rt.Fatalf("extractPomXML expected 1 clean comp, got %d: %+v", len(pomComps), pomComps)
		}

		goModPath := filepath.Join(dir, "go.mod")
		goModName := "github.com/" + rapid.StringMatching(`[a-z]{2,8}/[a-z]{2,8}`).Draw(rt, "goMod")
		goVer := rapid.StringMatching(`[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}`).Draw(rt, "goVer")
		goModBody := fmt.Sprintf("module example.com/app\n\nrequire (\n\t%s v%s\n\texample.com/emptyver v\n\texample.com/ctrl\x07mod v1.0.0\n)\n", goModName, goVer)
		_ = os.WriteFile(goModPath, []byte(goModBody), 0o600)
		goComps := extractGoMod(goModPath, dir)
		assertPURLHygiene(rt, goComps, "extractGoMod")
		if len(goComps) != 1 {
			rt.Fatalf("extractGoMod expected 1 clean comp (rejecting bare 'v' & ctrl chars), got %d: %+v", len(goComps), goComps)
		}
	})
}

func TestPBT_SBOM_ArbitraryMalformedInputsNeverPanic(t *testing.T) {
	dir := t.TempDir()
	rapid.Check(t, func(rt *rapid.T) {
		raw := rapid.SliceOfN(rapid.Byte(), 0, 512).Draw(rt, "rawBytes")
		p := filepath.Join(dir, "fuzz.manifest")
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			rt.Fatal(err)
		}
		assertPURLHygiene(rt, extractPackageJSON(p, dir), "malformed package.json")
		assertPURLHygiene(rt, extractPackageLock(p, dir), "malformed package-lock.json")
		assertPURLHygiene(rt, extractRequirementsTxt(p, dir), "malformed requirements.txt")
		assertPURLHygiene(rt, extractPomXML(p, dir), "malformed pom.xml")
		assertPURLHygiene(rt, extractGoMod(p, dir), "malformed go.mod")
	})
}

// =============================================================================
// 3c. Enrollment & Rotation Window Properties (`enroll.go`)
// =============================================================================

func TestPBT_Enroll_GenerateAgentCSR(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		rawCN := rapid.String().Draw(rt, "rawCN")
		// Limit CN length to avoid ASN.1 / UTF-8 extreme multi-KB allocations while staying unbounded over UTF-8 characters.
		if len(rawCN) > 64 {
			rawCN = truncate(rawCN, 64)
		}
		keyPEM, csrPEM, err := GenerateAgentCSR(rawCN)
		if err != nil {
			rt.Fatalf("GenerateAgentCSR(%q) failed: %v", rawCN, err)
		}

		keyBlk, _ := pem.Decode(keyPEM)
		if keyBlk == nil || keyBlk.Type != "EC PRIVATE KEY" {
			rt.Fatalf("invalid key PEM block for CN %q", rawCN)
		}
		priv, err := x509.ParseECPrivateKey(keyBlk.Bytes)
		if err != nil || priv.Curve != elliptic.P256() {
			rt.Fatalf("expected valid ECDSA P-256 key, err=%v", err)
		}

		csrBlk, _ := pem.Decode(csrPEM)
		if csrBlk == nil || csrBlk.Type != "CERTIFICATE REQUEST" {
			rt.Fatalf("invalid CSR PEM block for CN %q", rawCN)
		}
		csr, err := x509.ParseCertificateRequest(csrBlk.Bytes)
		if err != nil {
			rt.Fatalf("ParseCertificateRequest failed: %v", err)
		}
		if err := csr.CheckSignature(); err != nil {
			rt.Fatalf("CSR signature invalid: %v", err)
		}
		csrPub, ok := csr.PublicKey.(*ecdsa.PublicKey)
		if !ok || !csrPub.Equal(&priv.PublicKey) {
			rt.Fatal("CSR public key does not match generated ECDSA private key")
		}

		wantCN := strings.TrimSpace(rawCN)
		if wantCN == "" {
			wantCN = "agent:unknown"
		}
		if csr.Subject.CommonName != wantCN {
			rt.Fatalf("CSR CommonName = %q, want %q (raw=%q)", csr.Subject.CommonName, wantCN, rawCN)
		}
	})
}

func TestPBT_Enroll_CertNeedsRotationBoundary(t *testing.T) {
	dir := t.TempDir()
	// Reuse one CA keypair across rapid iterations to keep PBT super fast.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "PBT Test CA"},
		NotBefore:             time.Now().UTC().Add(-400 * 24 * time.Hour),
		NotAfter:              time.Now().UTC().Add(400 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}

	rapid.Check(t, func(rt *rapid.T) {
		offsetSec := rapid.Int64Range(-365*86400, 365*86400).Draw(rt, "offsetSec")
		renewSec := rapid.Int64Range(-86400, 180*86400).Draw(rt, "renewSec")

		effectiveRenew := time.Duration(renewSec) * time.Second
		if effectiveRenew <= 0 {
			effectiveRenew = 14 * 24 * time.Hour
		}
		offsetDur := time.Duration(offsetSec) * time.Second
		// Avoid razor-thin <5s wall-clock boundary jitter between cert creation and CertNeedsRotation evaluation.
		if diff := offsetDur - effectiveRenew; diff > -5*time.Second && diff < 5*time.Second {
			offsetDur += 10 * time.Second
		}

		cn := "agent:" + rapid.StringMatching(`[a-z0-9\-]{2,16}`).Draw(rt, "host")
		now := time.Now().UTC().Truncate(time.Second)
		notAfter := now.Add(offsetDur)
		notBefore := notAfter.Add(-24 * time.Hour)
		if notBefore.After(now) {
			notBefore = now.Add(-time.Hour)
		}

		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(rapid.Int64Range(2, 1<<30).Draw(rt, "serial")),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    notBefore,
			NotAfter:     notAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caTmpl, &caKey.PublicKey, caKey)
		if err != nil {
			rt.Fatalf("CreateCertificate: %v", err)
		}
		certPath := filepath.Join(dir, "pbt.crt")
		if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			rt.Fatal(err)
		}

		gotNeeds, gotExp, gotCN, err := CertNeedsRotation(certPath, time.Duration(renewSec)*time.Second)
		if err != nil {
			rt.Fatalf("CertNeedsRotation error: %v", err)
		}
		wantNeeds := offsetDur <= effectiveRenew
		if gotNeeds != wantNeeds {
			rt.Fatalf("CertNeedsRotation(offset=%v, renewBefore=%v -> eff=%v) = %v, want %v",
				offsetDur, time.Duration(renewSec)*time.Second, effectiveRenew, gotNeeds, wantNeeds)
		}
		if !gotExp.Equal(notAfter) {
			rt.Fatalf("returned NotAfter = %v, want %v", gotExp, notAfter)
		}
		if gotCN != cn {
			rt.Fatalf("returned CN = %q, want %q", gotCN, cn)
		}
	})
}
