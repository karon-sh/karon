package agent

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
	"pgregory.net/rapid"
)

// TestPostureOracle_ImageRefAndMultiPortExposure verifies posture engine invariants:
// 1. InspectContainerImageRef rejects non-hex @sha256: digests, handles case-insensitive schemes,
//    treats scheme-only strings as empty, and never lets a malformed digest mask a :latest tag.
// 2. Multi-port processes where one port is loopback and another matching port is network/internet
//    exposed MUST still fire debug-port-exposed, unencrypted-datastore, infra-control-exposed, and
//    shadow-ai-exposed regardless of ListeningPorts order!
// 3. Vault --dev is detected; Elasticsearch/OpenSearch with exposure="none" does not false-positive.
func TestPostureOracle_ImageRefAndMultiPortExposure(t *testing.T) {
	// 1. InspectContainerImageRef edge cases & properties.
	validHex64 := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	refCases := []struct {
		ref          string
		wantLatest   bool
		wantUnpinned bool
	}{
		{"", false, false},
		{"docker://", false, false},
		{"DOCKER://nginx:latest", true, true},
		{"CONTAINERD://ghcr.io/acme/app:1.2.3@sha256:" + validHex64, false, false},
		// Non-hex 64-char digest MUST NOT be treated as immutable!
		{"ghcr.io/acme/app:1.2.3@sha256:" + strings.Repeat("z", 64), false, true},
		{"ghcr.io/acme/app:latest@sha256:" + strings.Repeat("z", 64), true, true},
		{"ghcr.io/acme/app@sha256:not-a-valid-digest-at-all-1234567890", true, true},
		{"nginx:latest@sha256:deadbeef", true, true},
	}
	for _, tc := range refCases {
		gotLatest, gotUnpinned := InspectContainerImageRef(tc.ref, "")
		if gotLatest != tc.wantLatest || gotUnpinned != tc.wantUnpinned {
			t.Fatalf("InspectContainerImageRef(%q) = (%v, %v), want (%v, %v)",
				tc.ref, gotLatest, gotUnpinned, tc.wantLatest, tc.wantUnpinned)
		}
	}

	// Property: any non-hex @sha256: digest MUST report missingDigest == true.
	rapid.Check(t, func(rt *rapid.T) {
		badChar := rapid.SampledFrom([]string{"g", "z", "!", "_", "-"}).Draw(rt, "badChar")
		digest := strings.Repeat("a", 63) + badChar
		tag := rapid.SampledFrom([]string{"", ":latest", ":1.2.3"}).Draw(rt, "tag")
		ref := "ghcr.io/org/svc" + tag + "@sha256:" + digest
		isLatest, missingDigest := InspectContainerImageRef(ref, "")
		if !missingDigest {
			rt.Fatalf("non-hex digest %q falsely classified as pinned", ref)
		}
		wantLatest := tag == "" || tag == ":latest"
		if isLatest != wantLatest {
			rt.Fatalf("InspectContainerImageRef(%q): isLatest=%v, want %v", ref, isLatest, wantLatest)
		}
	})

	// 2. Property: Multi-port exposure blind spot — ordering of loopback vs exposed ports
	// MUST NEVER hide an exposed debug, datastore, control-plane, or AI inference port.
	rapid.Check(t, func(rt *rapid.T) {
		exposedFirst := rapid.Bool().Draw(rt, "exposedFirst")
		host := model.HostInfo{Hostname: "prod-01", OS: "linux"}

		makePorts := func(loopPort, expPort uint32) ([]uint32, []string) {
			if exposedFirst {
				return []uint32{expPort, loopPort}, []string{
					"0.0.0.0:" + itoaPort(expPort),
					"127.0.0.1:" + itoaPort(loopPort),
				}
			}
			return []uint32{loopPort, expPort}, []string{
				"127.0.0.1:" + itoaPort(loopPort),
				"0.0.0.0:" + itoaPort(expPort),
			}
		}

		// Debug port (5005 loopback + 9229 exposed)
		dPorts, dBinds := makePorts(5005, 9229)
		fDebug := AuditProcessPosture(host, []model.ProcessInfo{{
			PID: 10, Name: "node", Runtime: "nodejs",
			ListeningPorts: dPorts, ListeningBindings: dBinds, Exposure: "network",
		}})
		if !hasFindingCheck(fDebug, "debug-port-exposed") {
			rt.Fatalf("missed debug-port-exposed when loopback port listed first (exposedFirst=%v)", exposedFirst)
		}

		// Unencrypted datastore (6379 loopback + 9200 exposed)
		dsPorts, dsBinds := makePorts(6379, 9200)
		fDS := AuditProcessPosture(host, []model.ProcessInfo{{
			PID: 11, Name: "db", Runtime: "redis",
			ListeningPorts: dsPorts, ListeningBindings: dsBinds, Exposure: "network",
		}})
		if !hasFindingCheck(fDS, "unencrypted-datastore") {
			rt.Fatalf("missed unencrypted-datastore when loopback port listed first (exposedFirst=%v)", exposedFirst)
		}

		// Infra control plane (2181 loopback + 8500 exposed)
		cPorts, cBinds := makePorts(2181, 8500)
		fCtrl := AuditProcessPosture(host, []model.ProcessInfo{{
			PID: 12, Name: "consul", Runtime: "consul",
			ListeningPorts: cPorts, ListeningBindings: cBinds, Exposure: "network",
		}})
		if !hasFindingCheck(fCtrl, "infra-control-exposed") {
			rt.Fatalf("missed infra-control-exposed when loopback port listed first (exposedFirst=%v)", exposedFirst)
		}

		// Shadow AI endpoint (11434 loopback + 8000 exposed)
		aPorts, aBinds := makePorts(11434, 8000)
		fAI := AuditProcessPosture(host, []model.ProcessInfo{{
			PID: 13, Name: "vllm", Runtime: "vllm",
			ListeningPorts: aPorts, ListeningBindings: aBinds, Exposure: "network",
		}})
		if !hasFindingCheck(fAI, "shadow-ai-exposed") {
			rt.Fatalf("missed shadow-ai-exposed when loopback port listed first (exposedFirst=%v)", exposedFirst)
		}
	})

	// 3. Vault --dev (double dash) and Elasticsearch with exposure="none".
	fVault := AuditProcessPosture(model.HostInfo{Hostname: "v-1"}, []model.ProcessInfo{{
		PID: 20, Name: "vault", Runtime: "vault", Cmdline: "vault server --dev",
	}})
	if !hasFindingCheck(fVault, "infra-control-exposed") {
		t.Fatal("expected Vault --dev to trigger infra-control-exposed")
	}

	fESNone := AuditProcessPosture(model.HostInfo{Hostname: "es-1"}, []model.ProcessInfo{{
		PID: 21, Name: "java", Runtime: "elasticsearch", Framework: "Elasticsearch",
		Cmdline: "java -Dxpack.security.enabled=false", Exposure: "none",
	}})
	if hasFindingCheck(fESNone, "search-unauthenticated") {
		t.Fatal("expected Elasticsearch with exposure=\"none\" not to trigger network search-unauthenticated")
	}
}

// TestTLSScannerOracle_ConfigCommentsQuotesAndCertMetadata verifies TLS scanner invariants:
// 1. Nginx & Apache config parsers ignore '#' commented-out directives AND support quoted cert paths
//    (including paths containing spaces).
// 2. buildTLSCertInfo flags MD2-RSA as weak and never marks empty Subject/Issuer as self-signed.
func TestTLSScannerOracle_ConfigCommentsQuotesAndCertMetadata(t *testing.T) {
	dir := t.TempDir()
	spacedDir := filepath.Join(dir, "my ssl certs")
	if err := os.MkdirAll(spacedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	activeCert := filepath.Join(spacedDir, "site.crt")
	commentedCert := filepath.Join(dir, "old-commented.crt")
	if err := os.WriteFile(activeCert, []byte("dummy"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(commentedCert, []byte("dummy"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Nginx config with commented-out old cert and quoted path with spaces
	nginxConf := filepath.Join(dir, "nginx.conf")
	nginxBody := strings.Join([]string{
		"server {",
		"    # ssl_certificate " + commentedCert + ";",
		`    ssl_certificate "` + activeCert + `";`,
		"}",
	}, "\n")
	if err := os.WriteFile(nginxConf, []byte(nginxBody), 0o644); err != nil {
		t.Fatal(err)
	}
	nginxFound := findWebServerCertPaths("nginx", "nginx -c "+nginxConf)
	if len(nginxFound) != 1 || nginxFound[0] != activeCert {
		t.Fatalf("nginx cert extraction = %v, want [%s] (must ignore # comment and support quoted path with spaces)", nginxFound, activeCert)
	}

	// Apache config with commented-out old cert and quoted path with spaces
	apacheConf := filepath.Join(dir, "httpd.conf")
	apacheBody := strings.Join([]string{
		"<VirtualHost *:443>",
		"    # SSLCertificateFile " + commentedCert,
		`    SSLCertificateFile "` + activeCert + `"`,
		"</VirtualHost>",
	}, "\n")
	if err := os.WriteFile(apacheConf, []byte(apacheBody), 0o644); err != nil {
		t.Fatal(err)
	}
	apacheFound := findWebServerCertPaths("apache", "httpd -f "+apacheConf)
	if len(apacheFound) != 1 || apacheFound[0] != activeCert {
		t.Fatalf("apache cert extraction = %v, want [%s]", apacheFound, activeCert)
	}

	// buildTLSCertInfo: MD2-RSA must be WeakAlgo=true; empty Subject+Issuer must NOT be self-signed.
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	certMD2 := &x509.Certificate{
		Subject:            pkix.Name{},
		Issuer:             pkix.Name{},
		NotBefore:          now.Add(-24 * time.Hour),
		NotAfter:           now.Add(90 * 24 * time.Hour),
		SignatureAlgorithm: x509.MD2WithRSA,
	}
	ci := buildTLSCertInfo(certMD2, 443, "pem-file", "nginx", "/srv", now)
	if !ci.WeakAlgo {
		t.Fatalf("expected MD2-RSA to be flagged WeakAlgo=true, got %+v", ci)
	}
	if ci.IsSelfSigned {
		t.Fatalf("empty Subject/Issuer cert should not be marked IsSelfSigned=true: %+v", ci)
	}
}

func hasFindingCheck(findings []model.SecurityFinding, checkID string) bool {
	for _, f := range findings {
		if f.CheckID == checkID {
			return true
		}
	}
	return false
}

func itoaPort(p uint32) string {
	const digits = "0123456789"
	if p == 0 {
		return "0"
	}
	var buf [10]byte
	i := len(buf)
	for p > 0 {
		i--
		buf[i] = digits[p%10]
		p /= 10
	}
	return string(buf[i:])
}
