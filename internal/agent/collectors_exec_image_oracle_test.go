package agent

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// TestAgentCollectorsOracle_ExecTrustEnrollAndOSInfo verifies:
// 1. RotateAgentCertIfNeeded NEVER overwrites existing client.key/client.crt when server returns
//    empty or invalid client_cert_pem.
// 2. detectContainerIDFromCgroup rejects systemd unit names like "containerd.service" and only
//    accepts real hex container IDs.
func TestAgentCollectorsOracle_ExecTrustEnrollAndOSInfo(t *testing.T) {
	// 1. RotateAgentCertIfNeeded must fail safely WITHOUT corrupting existing client.key / client.crt
	// when the server returns empty client_cert_pem.
	dir := t.TempDir()
	// Write a valid expiring cert (expires in 1h < 14d renewBefore) + original key.
	origKey, origCert := makeTestSelfSignedCert(t, time.Now().UTC().Add(time.Hour))
	keyPath := filepath.Join(dir, "client.key")
	certPath := filepath.Join(dir, "client.crt")
	if err := os.WriteFile(keyPath, origKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, origCert, 0o644); err != nil {
		t.Fatal(err)
	}

	client := NewClient("https://karon.example.test", "key")
	client.httpClient = &http.Client{
		Transport: agentRTFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"client_cert_pem":"","common_name":"agent:h1"}`)),
				Header:     make(http.Header),
			}, nil
		}),
	}
	rotated, err := RotateAgentCertIfNeeded(context.Background(), client, dir, 14*24*time.Hour)
	if rotated || err == nil {
		t.Fatalf("expected error on empty rotation cert, got rotated=%v err=%v", rotated, err)
	}
	afterKey, _ := os.ReadFile(keyPath)
	afterCert, _ := os.ReadFile(certPath)
	if !bytes.Equal(afterKey, origKey) || !bytes.Equal(afterCert, origCert) {
		t.Fatal("CRITICAL: failed cert rotation overwrote/bricked existing client.key or client.crt!")
	}

	// 3. detectContainerIDFromCgroup must NOT misclassify systemd unit names as container IDs.
	hostCgroup := "0::/system.slice/containerd.service\n1:name=systemd:/system.slice/docker.service\n"
	if cid := parseSelfCgroupContainerID(hostCgroup); cid != "" {
		t.Fatalf("bare-metal host cgroup falsely produced container ID %q", cid)
	}
	validCID := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	k8sCgroup := "0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-" + validCID + ".scope\n"
	if cid := parseSelfCgroupContainerID(k8sCgroup); cid != validCID[:12] {
		t.Fatalf("expected short container ID %q, got %q", validCID[:12], cid)
	}
}

// TestAgentCollectorsOracle_ImageNameCloudPaaSAndBackendInfra verifies:
// 1. deriveAppNameFromImage handles registry ports (localhost:5000/org/app:v1) and URI schemes (docker://...).
// 2. parseGCPCloudSQLVersion strips edition suffixes (SQLSERVER_2019_STANDARD -> 2019).
// 3. Cloud Run image with both tag & digest produces a clean OCI PURL without ':tag' in package name.
// 4. extractManifestVersionFromArchive reads DEFLATE-compressed META-INF/MANIFEST.MF from real WAR/JAR zips.
// 5. detectKafkaKRaftMode ignores commented-out '# process.roles=...' lines in server.properties.
// 6. vcLogin does NOT retry legacy /rest session endpoint on 401 Unauthorized (avoids AD lockout).
func TestAgentCollectorsOracle_ImageNameCloudPaaSAndBackendInfra(t *testing.T) {
	// 1. deriveAppNameFromImage across registry ports, schemes, tags, and digests.
	rapid.Check(t, func(rt *rapid.T) {
		app := rapid.SampledFrom([]string{"checkout-api", "payments", "ledger-svc"}).Draw(rt, "app")
		reg := rapid.SampledFrom([]string{"localhost:5000", "registry.internal:8443", "ghcr.io", ""}).Draw(rt, "reg")
		scheme := rapid.SampledFrom([]string{"", "docker://", "containerd://"}).Draw(rt, "scheme")
		suffix := rapid.SampledFrom([]string{"", ":1.4.2", ":latest", "@sha256:0123456789abcdef"}).Draw(rt, "suffix")

		ref := scheme
		if reg != "" {
			ref += reg + "/org/"
		}
		ref += app + suffix
		if got := deriveAppNameFromImage(ref); got != app {
			rt.Fatalf("deriveAppNameFromImage(%q) = %q, want %q", ref, got, app)
		}
	})

	// 2. parseGCPCloudSQLVersion edition suffix stripping.
	if rt, ver := parseGCPCloudSQLVersion("SQLSERVER_2019_STANDARD"); rt != "mssql" || ver != "2019" {
		t.Fatalf("parseGCPCloudSQLVersion(SQLSERVER_2019_STANDARD) = (%q, %q), want (mssql, 2019)", rt, ver)
	}
	if rt, ver := parseGCPCloudSQLVersion("MYSQL_8_0_32"); rt != "mysql" || ver != "8.0.32" {
		t.Fatalf("parseGCPCloudSQLVersion(MYSQL_8_0_32) = (%q, %q), want (mysql, 8.0.32)", rt, ver)
	}

	// 3. Cloud Run image with tag + digest produces clean OCI PURL.
	gcpClient := &http.Client{
		Transport: agentRTFunc(func(r *http.Request) (*http.Response, error) {
			if strings.Contains(r.URL.Path, "/functions") {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"functions":[]}`)), Header: make(http.Header)}, nil
			}
			body := `{"services":[{"name":"projects/p/locations/us/services/pay","uri":"https://pay.run.app","template":{"containers":[{"image":"gcr.io/proj/pay-api:v1.2@sha256:abcdef012345"}]}}]}`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		}),
	}
	gcpSnap, err := collectGCPServerlessWithClient(context.Background(), GCPServerlessTarget{
		Project: "p", Region: "us", AccessToken: "tok",
		FunctionsBaseURL: "https://fn.test", CloudRunBaseURL: "https://run.test",
	}, "test", gcpClient, time.Now().UTC())
	if err != nil {
		t.Fatalf("collectGCPServerlessWithClient: %v", err)
	}
	if len(gcpSnap.SBOM.Components) != 1 || strings.Contains(gcpSnap.SBOM.Components[0].PURL, ":v1.2@") {
		t.Fatalf("Cloud Run PURL retained :tag before @digest: %+v", gcpSnap.SBOM.Components)
	}

	// 4. extractManifestVersionFromArchive must read real DEFLATE-compressed WAR/JAR archives.
	warPath := filepath.Join(t.TempDir(), "jenkins.war")
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	fh := &zip.FileHeader{Name: "META-INF/MANIFEST.MF", Method: zip.Deflate}
	w, err := zw.CreateHeader(fh)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("Manifest-Version: 1.0\r\nJenkins-Version: 2.452.3\r\n"))
	_ = zw.Close()
	if err := os.WriteFile(warPath, zbuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := extractManifestVersionFromArchive(warPath, "Jenkins-Version"); got != "2.452.3" {
		t.Fatalf("extractManifestVersionFromArchive compressed WAR = %q, want 2.452.3", got)
	}

	// 5. detectKafkaKRaftMode must ignore commented-out '# process.roles=broker,controller'.
	propsDir := t.TempDir()
	propsPath := filepath.Join(propsDir, "server.properties")
	propsBody := "# Example KRaft config:\n# process.roles=broker,controller\nzookeeper.connect=localhost:2181\n"
	if err := os.WriteFile(propsPath, []byte(propsBody), 0o644); err != nil {
		t.Fatal(err)
	}
	if detectKafkaKRaftMode([]string{"java", "kafka.Kafka", propsPath}, propsDir) {
		t.Fatal("detectKafkaKRaftMode falsely matched commented-out '# process.roles='")
	}

	// 6. vcLogin must NOT hit legacy endpoint when /api/session returns 401 Unauthorized.
	var vcPaths []string
	vcClient := &http.Client{
		Transport: agentRTFunc(func(r *http.Request) (*http.Response, error) {
			vcPaths = append(vcPaths, r.URL.Path)
			return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(strings.NewReader("bad creds")), Header: make(http.Header)}, nil
		}),
	}
	if _, _, err := vcLogin(context.Background(), vcClient, "https://vc.test", "user", "wrong"); err == nil {
		t.Fatal("expected error on 401")
	}
	if len(vcPaths) != 1 {
		t.Fatalf("vcLogin retried legacy endpoint on 401 Unauthorized (risks AD lockout): paths=%v", vcPaths)
	}

	// 7. zosmf parseNumericSuffix must clamp large values to math.MaxInt32 (never overflow or wrap to 0).
	if pid := parseNumericSuffix("STC999999999999"); pid != 2147483647 {
		t.Fatalf("parseNumericSuffix(12-digit) expected MaxInt32, got %d", pid)
	}
	if pid := parseNumericSuffix("STC99999999999999999999999"); pid != 2147483647 {
		t.Fatalf("parseNumericSuffix(int64 overflow) expected MaxInt32, got %d", pid)
	}
	if pid := parseNumericSuffix("JOB00123"); pid != 123 {
		t.Fatalf("parseNumericSuffix(JOB00123) expected 123, got %d", pid)
	}
}

func makeTestSelfSignedCert(t *testing.T, notAfter time.Time) (keyPEM, certPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "agent:h1"},
		NotBefore:    time.Now().UTC().Add(-time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(priv)
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
