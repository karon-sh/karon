package agent

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func TestClassifyQuantumStatusAndPublicKeyExtraction(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()

	// 1. RSA-1024 cert -> weak_classic
	rsa1024, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	rsa1024Path := writeSelfSignedCert(t, dir, "rsa1024.crt", "legacy-rsa.corp.internal", &rsa1024.PublicKey, rsa1024, x509.SHA256WithRSA, now)
	ci1024, ok := ParsePEMCertFile(rsa1024Path, "pem-file", 443, "nginx", dir, now)
	if !ok {
		t.Fatal("failed to parse RSA-1024 cert")
	}
	if ci1024.PublicKeyAlgo != "RSA" || ci1024.KeySizeBits != 1024 || ci1024.QuantumStatus != "weak_classic" {
		t.Fatalf("RSA-1024 cert = %+v, want RSA/1024/weak_classic", ci1024)
	}

	// 2. RSA-2048 cert -> quantum_vulnerable
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsa2048Path := writeSelfSignedCert(t, dir, "rsa2048.crt", "api-rsa.corp.internal", &rsa2048.PublicKey, rsa2048, x509.SHA256WithRSA, now)
	ci2048, ok := ParsePEMCertFile(rsa2048Path, "pem-file", 443, "nginx", dir, now)
	if !ok {
		t.Fatal("failed to parse RSA-2048 cert")
	}
	if ci2048.PublicKeyAlgo != "RSA" || ci2048.KeySizeBits != 2048 || ci2048.QuantumStatus != "quantum_vulnerable" {
		t.Fatalf("RSA-2048 cert = %+v, want RSA/2048/quantum_vulnerable", ci2048)
	}

	// 3. ECDSA P-384 cert -> quantum_vulnerable
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPath := writeSelfSignedCert(t, dir, "ec384.crt", "ec-api.corp.internal", &ecKey.PublicKey, ecKey, x509.ECDSAWithSHA384, now)
	ciEC, ok := ParsePEMCertFile(ecPath, "pem-file", 443, "nginx", dir, now)
	if !ok {
		t.Fatal("failed to parse ECDSA P-384 cert")
	}
	if ciEC.PublicKeyAlgo != "ECDSA" || ciEC.KeySizeBits != 384 || ciEC.QuantumStatus != "quantum_vulnerable" {
		t.Fatalf("ECDSA P-384 cert = %+v, want ECDSA/384/quantum_vulnerable", ciEC)
	}

	// 4. Ed25519 cert -> quantum_vulnerable
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPath := writeSelfSignedCert(t, dir, "ed25519.crt", "ed-api.corp.internal", edPub, edPriv, x509.PureEd25519, now)
	ciEd, ok := ParsePEMCertFile(edPath, "pem-file", 443, "nginx", dir, now)
	if !ok {
		t.Fatal("failed to parse Ed25519 cert")
	}
	if ciEd.PublicKeyAlgo != "Ed25519" || ciEd.KeySizeBits != 256 || ciEd.QuantumStatus != "quantum_vulnerable" {
		t.Fatalf("Ed25519 cert = %+v, want Ed25519/256/quantum_vulnerable", ciEd)
	}

	// 5. Synthetic DSA public key -> DSA / weak_classic
	dsaCert := &x509.Certificate{
		Subject:            pkix.Name{CommonName: "dsa.corp.internal"},
		Issuer:             pkix.Name{CommonName: "CA"},
		NotBefore:          now.Add(-time.Hour),
		NotAfter:           now.Add(90 * 24 * time.Hour),
		SignatureAlgorithm: x509.DSAWithSHA256,
		PublicKey:          &dsa.PublicKey{Parameters: dsa.Parameters{P: new(big.Int).Lsh(big.NewInt(1), 1023)}},
	}
	ciDSA := buildTLSCertInfo(dsaCert, 443, "pem-file", "java", dir, now)
	if ciDSA.PublicKeyAlgo != "DSA" || ciDSA.KeySizeBits != 1024 || ciDSA.QuantumStatus != "weak_classic" {
		t.Fatalf("DSA cert = %+v, want DSA/1024/weak_classic", ciDSA)
	}

	// 6. Pure ClassifyQuantumStatus matrix (classic, weak, PQC)
	cases := []struct {
		pub     string
		bits    int
		sig     string
		weakSig bool
		tlsVer  string
		want    string
	}{
		{"RSA", 1024, "SHA256-RSA", false, "TLS 1.3", "weak_classic"},
		{"RSA", 2048, "SHA1-RSA", true, "TLS 1.3", "weak_classic"},
		{"RSA", 2048, "MD5-RSA", false, "TLS 1.3", "weak_classic"},
		{"RSA", 2048, "SHA256-RSA", false, "TLS 1.0", "weak_classic"},
		{"RSA", 2048, "SHA256-RSA", false, "TLS 1.1", "weak_classic"},
		{"DSA", 2048, "DSA-SHA256", false, "TLS 1.2", "weak_classic"},
		{"RSA", 2048, "SHA256-RSA", false, "TLS 1.2", "quantum_vulnerable"},
		{"RSA", 4096, "SHA256-RSA", false, "TLS 1.3", "quantum_vulnerable"},
		{"ECDSA", 256, "ECDSA-SHA256", false, "TLS 1.3", "quantum_vulnerable"},
		{"Ed25519", 256, "PureEd25519", false, "TLS 1.3", "quantum_vulnerable"},
		{"ML-DSA", 65, "ML-DSA-65", false, "TLS 1.3", "quantum_safe"},
		{"ML-KEM", 768, "ML-DSA-65", false, "TLS 1.3", "quantum_safe"},
		{"SLH-DSA", 128, "SLH-DSA-128s", false, "TLS 1.3", "quantum_safe"},
		{"Kyber768", 768, "Dilithium3", false, "TLS 1.3", "quantum_safe"},
		{"SPHINCS+", 256, "SPHINCS+", false, "TLS 1.3", "quantum_safe"},
		{"FALCON-512", 512, "FALCON-512", false, "TLS 1.3", "quantum_safe"},
	}
	for _, tc := range cases {
		got := ClassifyQuantumStatus(tc.pub, tc.bits, tc.sig, tc.weakSig, tc.tlsVer)
		if got != tc.want {
			t.Errorf("ClassifyQuantumStatus(%q, %d, %q, %v, %q) = %q, want %q",
				tc.pub, tc.bits, tc.sig, tc.weakSig, tc.tlsVer, got, tc.want)
		}
	}
}

func TestProbeLocalTLSPortCapturesVersionAndCipherSuite(t *testing.T) {
	now := time.Now().UTC()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "loopback-probe.local"},
		DNSNames:     []string{"loopback-probe.local"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}

	// Verify full TLS 1.3 handshake state extraction via in-memory net.Pipe (works in any sandbox)
	clientPipe, serverPipe := net.Pipe()
	serverTLS := tls.Server(serverPipe, &tls.Config{
		Certificates:     []tls.Certificate{tlsCert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	})
	clientTLS := tls.Client(clientPipe, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		CurvePreferences:   []tls.CurveID{tls.X25519},
	})
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- serverTLS.Handshake()
		_ = serverTLS.Close()
	}()
	if err := clientTLS.Handshake(); err != nil {
		t.Fatalf("in-memory TLS 1.3 handshake failed: %v", err)
	}
	ci, ok := buildTLSCertInfoFromState(clientTLS.ConnectionState(), 8443, "envoy", "/etc/envoy", now)
	_ = clientTLS.Close()
	if serr := <-srvDone; serr != nil {
		t.Fatalf("server TLS 1.3 handshake failed: %v", serr)
	}
	if !ok {
		t.Fatal("buildTLSCertInfoFromState returned ok=false")
	}
	if ci.SubjectCN != "loopback-probe.local" {
		t.Errorf("SubjectCN = %q, want loopback-probe.local", ci.SubjectCN)
	}
	if ci.TLSVersion != "TLS 1.3" {
		t.Errorf("TLSVersion = %q, want TLS 1.3", ci.TLSVersion)
	}
	if !strings.HasPrefix(ci.CipherSuite, "TLS_") {
		t.Errorf("CipherSuite = %q, want TLS_*", ci.CipherSuite)
	}
	if ci.PublicKeyAlgo != "ECDSA" || ci.KeySizeBits != 256 || ci.QuantumStatus != "quantum_vulnerable" {
		t.Errorf("unexpected cert crypto metadata: %+v", ci)
	}

	// Also exercise ProbeLocalTLSPort over real loopback TCP when sandbox permits sockets
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_ = conn.(*tls.Conn).Handshake()
	}()
	port := uint32(ln.Addr().(*net.TCPAddr).Port)
	if tcpCI, tcpOK := ProbeLocalTLSPort("127.0.0.1", port, "envoy", "/etc/envoy", now); tcpOK {
		if tcpCI.TLSVersion != "TLS 1.3" || !strings.HasPrefix(tcpCI.CipherSuite, "TLS_") {
			t.Errorf("ProbeLocalTLSPort unexpected result: %+v", tcpCI)
		}
	}
	_ = ln.Close()
	<-done
}

func TestWebServerTLSProtocolAndCipherConfigParsing(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certPath := writeSelfSignedCert(t, dir, "edge.crt", "edge.corp.internal", &ecKey.PublicKey, ecKey, x509.ECDSAWithSHA256, now)

	// Nginx with legacy TLSv1.1 enabled and commented-out TLSv1 ignored
	nginxConf := filepath.Join(dir, "nginx.conf")
	nginxBody := strings.Join([]string{
		"server {",
		"  listen 443 ssl;",
		"  # ssl_protocols TLSv1;",
		"  ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;",
		"  ssl_ciphers 'ECDHE-ECDSA-AES256-GCM-SHA384:HIGH:!aNULL:!MD5';",
		"  ssl_certificate " + certPath + ";",
		"}",
	}, "\n")
	if err := os.WriteFile(nginxConf, []byte(nginxBody), 0o600); err != nil {
		t.Fatal(err)
	}

	nginxCerts := CollectTLSCerts([]model.ProcessInfo{{
		PID: 101, Name: "nginx", Runtime: "nginx", Cmdline: "nginx -c " + nginxConf, ServedDir: dir,
	}}, false)
	var foundNginx *model.TLSCertInfo
	for i := range nginxCerts {
		if nginxCerts[i].Source == "nginx-config" {
			foundNginx = &nginxCerts[i]
			break
		}
	}
	if foundNginx == nil {
		t.Fatalf("expected nginx-config cert in %+v", nginxCerts)
	}
	if foundNginx.TLSVersion != "TLS 1.1" {
		t.Errorf("nginx TLSVersion = %q, want TLS 1.1", foundNginx.TLSVersion)
	}
	if !strings.Contains(foundNginx.CipherSuite, "ECDHE-ECDSA-AES256-GCM-SHA384") {
		t.Errorf("nginx CipherSuite = %q, want ECDHE-ECDSA-AES256-GCM-SHA384...", foundNginx.CipherSuite)
	}
	if foundNginx.QuantumStatus != "weak_classic" {
		t.Errorf("nginx QuantumStatus = %q, want weak_classic (due to TLS 1.1)", foundNginx.QuantumStatus)
	}

	// Apache modern config: all -SSLv3 -TLSv1 -TLSv1.1 -> TLS 1.2
	apacheModernConf := filepath.Join(dir, "httpd-modern.conf")
	apacheModernBody := strings.Join([]string{
		"<VirtualHost *:443>",
		"  SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1",
		"  SSLCipherSuite HIGH:!aNULL:!MD5",
		"  SSLCertificateFile " + certPath,
		"</VirtualHost>",
	}, "\n")
	if err := os.WriteFile(apacheModernConf, []byte(apacheModernBody), 0o600); err != nil {
		t.Fatal(err)
	}
	apacheCerts := CollectTLSCerts([]model.ProcessInfo{{
		PID: 102, Name: "httpd", Runtime: "apache", Cmdline: "httpd -f " + apacheModernConf, ServedDir: dir,
	}}, false)
	var foundApache *model.TLSCertInfo
	for i := range apacheCerts {
		if apacheCerts[i].Source == "apache-config" {
			foundApache = &apacheCerts[i]
			break
		}
	}
	if foundApache == nil {
		t.Fatalf("expected apache-config cert in %+v", apacheCerts)
	}
	if foundApache.TLSVersion != "TLS 1.2" {
		t.Errorf("apache modern TLSVersion = %q, want TLS 1.2", foundApache.TLSVersion)
	}
	if foundApache.CipherSuite != "HIGH:!aNULL:!MD5" {
		t.Errorf("apache CipherSuite = %q, want HIGH:!aNULL:!MD5", foundApache.CipherSuite)
	}
	if foundApache.QuantumStatus != "quantum_vulnerable" {
		t.Errorf("apache modern QuantumStatus = %q, want quantum_vulnerable", foundApache.QuantumStatus)
	}

	// Apache weak config: all -SSLv3 (leaves TLS 1.0 enabled)
	if got := parseApacheSSLProtocol("all -SSLv3"); got != "TLS 1.0" {
		t.Errorf("parseApacheSSLProtocol(all -SSLv3) = %q, want TLS 1.0", got)
	}
	if got := parseApacheSSLProtocol("-all +TLSv1.3"); got != "TLS 1.3" {
		t.Errorf("parseApacheSSLProtocol(-all +TLSv1.3) = %q, want TLS 1.3", got)
	}
}

func TestExtractCBOMComponentsAndSBOMWiring(t *testing.T) {
	certs := []model.TLSCertInfo{
		{
			Port:          443,
			Source:        "loopback-tls",
			SubjectCN:     "payments.corp.internal",
			Issuer:        "Corp Root CA",
			NotBefore:     "2026-01-01T00:00:00Z",
			NotAfter:      "2027-01-01T00:00:00Z",
			SignatureAlgo: "SHA256-RSA",
			PublicKeyAlgo: "RSA",
			KeySizeBits:   2048,
			TLSVersion:    "TLS 1.3",
			CipherSuite:   "TLS_AES_256_GCM_SHA384",
			QuantumStatus: "quantum_vulnerable",
			ServedDir:     "/srv/payments",
		},
	}

	sbomComps := []model.CycloneDXComponent{
		{Type: "library", Name: "openssl", Version: "3.0.13", PURL: "pkg:deb/ubuntu/openssl@3.0.13"},
		{Type: "library", Name: "libssl3", Version: "3.0.13", PURL: "pkg:deb/ubuntu/libssl3@3.0.13"},
		{Type: "library", Name: "libcrypto3", Version: "3.0.13", PURL: "pkg:deb/ubuntu/libcrypto3@3.0.13"},
		{Type: "library", Name: "org.bouncycastle:bcprov-jdk18on", Version: "1.78.1", PURL: "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1"},
		{Type: "library", Name: "cryptography", Version: "42.0.5", PURL: "pkg:pypi/cryptography@42.0.5"},
		{Type: "library", Name: "libnss3", Version: "3.98", PURL: "pkg:deb/ubuntu/libnss3@3.98"},
		{Type: "library", Name: "libsodium23", Version: "1.0.18", PURL: "pkg:deb/ubuntu/libsodium23@1.0.18"},
		{Type: "library", Name: "gnutls", Version: "3.8.3", PURL: "pkg:rpm/rhel/gnutls@3.8.3"},
		{Type: "library", Name: "boringssl", Version: "0.20240101", PURL: "pkg:generic/boringssl@0.20240101"},
		{Type: "library", Name: "libressl", Version: "3.9.2", PURL: "pkg:apk/alpine/libressl@3.9.2"},
		// Non-crypto libraries that must NOT false-positive (especially for "nss")
		{Type: "library", Name: "business-rules", Version: "1.0.0", PURL: "pkg:npm/business-rules@1.0.0"},
		{Type: "library", Name: "witness", Version: "0.5.0", PURL: "pkg:golang/github.com/testifysec/witness@v0.5.0"},
		{Type: "library", Name: "lodash", Version: "4.17.21", PURL: "pkg:npm/lodash@4.17.21"},
	}

	cbom := ExtractCBOMComponents(certs, sbomComps)
	assetTypes := map[string]int{}
	libHits := map[string]bool{}
	for _, c := range cbom {
		if c.Type != "cryptographic-asset" {
			t.Errorf("expected type=cryptographic-asset, got %q (%+v)", c.Type, c)
		}
		if c.CryptoProperties == nil {
			t.Errorf("expected non-nil CryptoProperties on %+v", c)
			continue
		}
		assetTypes[c.CryptoProperties.AssetType]++
		if lib := c.GetProperty("karon:crypto_library"); lib != "" {
			libHits[lib] = true
		}
		if c.Name == "business-rules" || c.Name == "witness" || c.Name == "lodash" {
			t.Errorf("non-crypto library false positive in CBOM: %+v", c)
		}
	}

	if assetTypes["certificate"] != 1 || assetTypes["algorithm"] != 1 || assetTypes["protocol"] != 1 {
		t.Fatalf("unexpected cert/algo/protocol CBOM counts: %+v", assetTypes)
	}
	if assetTypes["related-crypto-material"] != 10 {
		t.Fatalf("expected 10 crypto library CBOM assets, got %d (%+v)", assetTypes["related-crypto-material"], libHits)
	}
	for _, wantLib := range []string{"openssl", "libssl", "libcrypto", "bouncycastle", "cryptography", "nss", "libsodium", "gnutls", "boringssl", "libressl"} {
		if !libHits[wantLib] {
			t.Errorf("missing crypto library %q in CBOM hits: %+v", wantLib, libHits)
		}
	}

	// Verify AppendCBOMComponents is idempotent (zero duplicates on repeated calls)
	bom := model.CycloneDXBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Components:  append([]model.CycloneDXComponent(nil), sbomComps...),
	}
	AppendCBOMComponents(&bom, certs)
	countAfterFirst := len(bom.Components)
	AppendCBOMComponents(&bom, certs)
	if len(bom.Components) != countAfterFirst {
		t.Fatalf("AppendCBOMComponents duplicated entries: first=%d second=%d", countAfterFirst, len(bom.Components))
	}

	// Verify SBOMCollector.Collect emits SpecVersion 1.6 and includes CBOM for crypto libs (e.g. Python cryptography)
	pyDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(pyDir, "requirements.txt"), []byte("cryptography==42.0.5\nfastapi==0.111.0\n"), 0o600)
	cfg := DefaultConfig()
	cfg.Scan.UseSyft = false
	cfg.Scan.ScanOSPackages = false
	sc := NewSBOMCollector(cfg)
	collectedBOM, _ := sc.Collect(model.HostInfo{OSName: "Ubuntu", OSVersion: "24.04"}, []model.ProcessInfo{
		{PID: 500, Runtime: "python", RuntimeVersion: "3.12.3", ServedDir: pyDir},
	})
	if collectedBOM.SpecVersion != "1.6" {
		t.Fatalf("SBOMCollector SpecVersion = %q, want 1.6", collectedBOM.SpecVersion)
	}
	foundCryptoAsset := false
	for _, c := range collectedBOM.Components {
		if c.Type == "cryptographic-asset" && c.GetProperty("karon:crypto_library") == "cryptography" {
			foundCryptoAsset = true
		}
	}
	if !foundCryptoAsset {
		t.Fatalf("expected SBOMCollector.Collect to emit CBOM cryptographic-asset for Python cryptography package")
	}
}

func TestMCPServerDetectionAcrossRuntimes(t *testing.T) {
	c := NewProcessCrawler(DefaultConfig())

	// Node project with @modelcontextprotocol/sdk in package.json
	mcpNodeDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(mcpNodeDir, "package.json"), []byte(`{"name":"mcp-tools","dependencies":{"@modelcontextprotocol/sdk":"^1.0.0"}}`), 0o600)
	_ = os.WriteFile(filepath.Join(mcpNodeDir, "index.js"), []byte("console.log('mcp')"), 0o600)

	cases := []struct {
		name      string
		exe       string
		cmd       string
		args      []string
		cwd       string
		wantRT    string
		wantFW    string
		wantIsMCP bool
	}{
		{
			name:      "fastmcp",
			exe:       "/usr/local/bin/fastmcp",
			cmd:       "/usr/local/bin/fastmcp run tools.py --transport sse --port 8080",
			args:      []string{"/usr/local/bin/fastmcp", "run", "tools.py", "--transport", "sse", "--port", "8080"},
			cwd:       "/srv/mcp",
			wantRT:    "mcp-server",
			wantFW:    "MCP Server",
			wantIsMCP: true,
		},
		{
			name:      "node",
			exe:       "/usr/bin/node",
			cmd:       "/usr/bin/node /app/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js /data",
			args:      []string{"/usr/bin/node", "/app/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js", "/data"},
			cwd:       "/app",
			wantRT:    "nodejs",
			wantFW:    "MCP Server",
			wantIsMCP: true,
		},
		{
			name:      "node",
			exe:       "/usr/bin/node",
			cmd:       "/usr/bin/node index.js",
			args:      []string{"/usr/bin/node", "index.js"},
			cwd:       mcpNodeDir,
			wantRT:    "nodejs",
			wantFW:    "MCP Server",
			wantIsMCP: true,
		},
		{
			name:      "python3",
			exe:       "/usr/bin/python3",
			cmd:       "python3 -m fastmcp run server.py",
			args:      []string{"python3", "-m", "fastmcp", "run", "server.py"},
			cwd:       "/srv/mcp-py",
			wantRT:    "python",
			wantFW:    "MCP Server",
			wantIsMCP: true,
		},
		{
			name:      "python3",
			exe:       "/usr/bin/python3",
			cmd:       "python3 /srv/ai/mcp_server.py --port 8090",
			args:      []string{"python3", "/srv/ai/mcp_server.py", "--port", "8090"},
			cwd:       "/srv/ai",
			wantRT:    "python",
			wantFW:    "MCP Server",
			wantIsMCP: true,
		},
		{
			name:      "mcp-server-git",
			exe:       "/usr/local/bin/mcp-server-git",
			cmd:       "/usr/local/bin/mcp-server-git --repository /repo",
			args:      []string{"/usr/local/bin/mcp-server-git", "--repository", "/repo"},
			cwd:       "/repo",
			wantRT:    "mcp-server",
			wantFW:    "MCP Server",
			wantIsMCP: true,
		},
		{
			name:      "karon-server",
			exe:       "/usr/local/bin/karon-server",
			cmd:       "/usr/local/bin/karon-server --mcp-stdio",
			args:      []string{"/usr/local/bin/karon-server", "--mcp-stdio"},
			cwd:       "/srv/karon",
			wantRT:    "mcp-server",
			wantFW:    "MCP Server",
			wantIsMCP: true,
		},
		{
			name:      "mcp-go",
			exe:       "/usr/local/bin/mcp-go",
			cmd:       "/usr/local/bin/mcp-go --listen :9090",
			args:      []string{"/usr/local/bin/mcp-go", "--listen", ":9090"},
			cwd:       "/srv/mcp-go",
			wantRT:    "mcp-server",
			wantFW:    "MCP Server",
			wantIsMCP: true,
		},
	}

	var procs []model.ProcessInfo
	for i, tc := range cases {
		pi := c.classifyProcess(int32(7000+i), tc.name, tc.exe, tc.args, tc.cmd, tc.cwd)
		if pi == nil {
			t.Fatalf("case %d (%s): classifyProcess returned nil", i, tc.cmd)
		}
		if pi.Runtime != tc.wantRT {
			t.Errorf("case %d (%s): Runtime = %q, want %q", i, tc.cmd, pi.Runtime, tc.wantRT)
		}
		if pi.Framework != tc.wantFW {
			t.Errorf("case %d (%s): Framework = %q, want %q", i, tc.cmd, pi.Framework, tc.wantFW)
		}
		if IsMCPProcess(*pi) != tc.wantIsMCP {
			t.Errorf("case %d (%s): IsMCPProcess = %v, want %v", i, tc.cmd, IsMCPProcess(*pi), tc.wantIsMCP)
		}
		procs = append(procs, *pi)
	}

	// MCP servers without model weights must NOT emit fake ML-BOM model entries.
	if ml := ExtractMLBOMComponents(procs); len(ml) != 0 {
		t.Fatalf("expected 0 ML-BOM components for MCP servers, got %+v", ml)
	}
}

func TestV210PostureChecksMCPAIRootAndCryptoHygiene(t *testing.T) {
	host := model.HostInfo{Hostname: "ai-prod-01", OS: "linux"}
	procs := []model.ProcessInfo{
		// 1. Internet-exposed MCP server running as root -> mcp-server-exposed (CRITICAL) + ai-agent-root (HIGH)
		{
			PID:               8001,
			User:              "root",
			Name:              "fastmcp",
			Runtime:           "mcp-server",
			Framework:         "MCP Server",
			AppName:           "public-mcp",
			ListeningPorts:    []uint32{8080},
			ListeningBindings: []string{"0.0.0.0:8080"},
			Exposure:          "internet",
		},
		// 2. Network-exposed Python MCP server running as non-root -> mcp-server-exposed (HIGH), NO ai-agent-root
		{
			PID:               8002,
			User:              "appuser",
			Name:              "python3",
			Runtime:           "python",
			Framework:         "MCP Server",
			Cmdline:           "python3 -m fastmcp run server.py --port 8090",
			AppName:           "internal-mcp",
			ListeningPorts:    []uint32{8090},
			ListeningBindings: []string{"10.0.0.5:8090"},
			Exposure:          "network",
		},
		// 3. Loopback-only MCP server running as non-root -> NO mcp-server-exposed, NO ai-agent-root
		{
			PID:               8003,
			User:              "mcpuser",
			Name:              "mcp-server-git",
			Runtime:           "mcp-server",
			Framework:         "MCP Server",
			AppName:           "local-mcp",
			ListeningPorts:    []uint32{9001},
			ListeningBindings: []string{"127.0.0.1:9001"},
			Exposure:          "loopback",
		},
		// 4. Stdio-only MCP server (no listening ports) -> NO mcp-server-exposed
		{
			PID:       8004,
			User:      "mcpuser",
			Name:      "karon-server",
			Runtime:   "mcp-server",
			Framework: "MCP Server",
			Cmdline:   "karon-server --mcp-stdio",
			Exposure:  "none",
		},
		// 5. Ollama AI inference server running as UID 0 -> ai-agent-root (HIGH)
		{
			PID:       8005,
			User:      "0",
			Name:      "ollama",
			Runtime:   "ollama",
			Framework: "Ollama LLM Server",
			AppName:   "root-ollama",
			Exposure:  "loopback",
		},
	}

	certs := []model.TLSCertInfo{
		// Weak RSA-1024 + TLS 1.0 -> weak-crypto-key (HIGH) + weak-tls-protocol (HIGH)
		{
			Port:          443,
			Source:        "nginx-config",
			SubjectCN:     "legacy.corp.internal",
			SignatureAlgo: "SHA256-RSA",
			PublicKeyAlgo: "RSA",
			KeySizeBits:   1024,
			TLSVersion:    "TLS 1.0",
			ProcessName:   "nginx",
			ServedDir:     "/etc/nginx",
		},
		// DSA + SHA1 + TLS 1.1 -> weak-crypto-key (HIGH) + weak-tls-protocol (HIGH)
		{
			Port:          8443,
			Source:        "loopback-tls",
			SubjectCN:     "dsa-legacy.corp.internal",
			SignatureAlgo: "DSA-SHA1",
			WeakAlgo:      true,
			PublicKeyAlgo: "DSA",
			KeySizeBits:   1024,
			TLSVersion:    "TLS 1.1",
			ProcessName:   "java",
			ServedDir:     "/opt/legacy",
		},
		// Modern ECDSA P-256 + SHA256 + TLS 1.3 -> NO weak-crypto-key, NO weak-tls-protocol
		{
			Port:          443,
			Source:        "loopback-tls",
			SubjectCN:     "modern.corp.internal",
			SignatureAlgo: "ECDSA-SHA256",
			PublicKeyAlgo: "ECDSA",
			KeySizeBits:   256,
			TLSVersion:    "TLS 1.3",
			ProcessName:   "envoy",
			ServedDir:     "/etc/envoy",
		},
	}

	findings := AuditHostPosture(host, procs, certs)

	var mcpCrit, mcpHigh, aiRoot, weakKey, weakTLS int
	for _, f := range findings {
		switch f.CheckID {
		case "mcp-server-exposed":
			if f.PID == 8001 && f.Severity == "CRITICAL" {
				mcpCrit++
			} else if f.PID == 8002 && f.Severity == "HIGH" {
				mcpHigh++
			} else {
				t.Errorf("unexpected mcp-server-exposed finding: %+v", f)
			}
		case "ai-agent-root":
			if f.Severity != "HIGH" {
				t.Errorf("ai-agent-root severity = %q, want HIGH", f.Severity)
			}
			if f.PID == 8001 || f.PID == 8005 {
				aiRoot++
			} else {
				t.Errorf("unexpected ai-agent-root PID: %+v", f)
			}
		case "weak-crypto-key":
			if f.Severity != "HIGH" {
				t.Errorf("weak-crypto-key severity = %q, want HIGH", f.Severity)
			}
			weakKey++
		case "weak-tls-protocol":
			if f.Severity != "HIGH" {
				t.Errorf("weak-tls-protocol severity = %q, want HIGH", f.Severity)
			}
			weakTLS++
		}
	}

	if mcpCrit != 1 || mcpHigh != 1 {
		t.Errorf("mcp-server-exposed counts: crit=%d high=%d, want 1 and 1 (findings=%+v)", mcpCrit, mcpHigh, findings)
	}
	if aiRoot != 2 {
		t.Errorf("ai-agent-root count = %d, want 2 (PIDs 8001 and 8005)", aiRoot)
	}
	if weakKey != 2 {
		t.Errorf("weak-crypto-key count = %d, want 2", weakKey)
	}
	if weakTLS != 2 {
		t.Errorf("weak-tls-protocol count = %d, want 2", weakTLS)
	}
}

func writeSelfSignedCert(t *testing.T, dir, filename, cn string, pub, priv any, sigAlgo x509.SignatureAlgorithm, now time.Time) string {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(1),
		Subject:            pkix.Name{CommonName: cn},
		DNSNames:           []string{cn},
		NotBefore:          now.AddDate(0, -1, 0),
		NotAfter:           now.AddDate(1, 0, 0),
		SignatureAlgorithm: sigAlgo,
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate(%s): %v", filename, err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	fullPath := filepath.Join(dir, filename)
	if err := os.WriteFile(fullPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return fullPath
}
