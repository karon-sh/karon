package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

type testPKIBundle struct {
	rootPool  *x509.CertPool
	caCert    *x509.Certificate
	caKey     *ecdsa.PrivateKey
	leafTLS   tls.Certificate
	expiredTL tls.Certificate
	selfTLS   tls.Certificate
}

func makeTestPKIBundle(t *testing.T, now time.Time) testPKIBundle {
	t.Helper()

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Karon Test Root CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	rootPool := x509.NewCertPool()
	rootPool.AddCert(rootCert)

	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Karon Test Intermediate CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	interCert, err := x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "pqc-gateway.internal"},
		DNSNames:     []string{"pqc-gateway.internal", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, interCert, &leafKey.PublicKey, interKey)
	if err != nil {
		t.Fatal(err)
	}

	expTmpl := *leafTmpl
	expTmpl.SerialNumber = big.NewInt(4)
	expTmpl.Subject = pkix.Name{CommonName: "expired-svc.internal"}
	expTmpl.NotBefore = now.Add(-48 * time.Hour)
	expTmpl.NotAfter = now.Add(-2 * time.Hour)
	expDER, err := x509.CreateCertificate(rand.Reader, &expTmpl, interCert, &leafKey.PublicKey, interKey)
	if err != nil {
		t.Fatal(err)
	}

	selfKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	selfTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(5),
		Subject:      pkix.Name{CommonName: "selfsigned.internal"},
		DNSNames:     []string{"selfsigned.internal"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(60 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	selfDER, err := x509.CreateCertificate(rand.Reader, selfTmpl, selfTmpl, &selfKey.PublicKey, selfKey)
	if err != nil {
		t.Fatal(err)
	}

	return testPKIBundle{
		rootPool:  rootPool,
		caCert:    rootCert,
		caKey:     rootKey,
		leafTLS:   tls.Certificate{Certificate: [][]byte{leafDER, interDER}, PrivateKey: leafKey},
		expiredTL: tls.Certificate{Certificate: [][]byte{expDER, interDER}, PrivateKey: leafKey},
		selfTLS:   tls.Certificate{Certificate: [][]byte{selfDER}, PrivateKey: selfKey},
	}
}

func startInProcessTLSServer(t *testing.T, cfg *tls.Config) (uint32, *atomic.Int32, func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Skipf("loopback TCP socket unavailable in sandbox: %v", err)
	}
	var handshakes atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				handshakes.Add(1)
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()
	port := uint32(ln.Addr().(*net.TCPAddr).Port)
	return port, &handshakes, func() {
		_ = ln.Close()
		<-done
	}
}

func TestV230TLSProbeHybridPQCAndClassicalCurves(t *testing.T) {
	now := time.Now().UTC()
	pki := makeTestPKIBundle(t, now)

	// 1. Server negotiating TLS 1.3 with X25519MLKEM768 hybrid PQC
	pqcPort, _, stopPQC := startInProcessTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{pki.leafTLS},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	defer stopPQC()

	pqcCI, ok := ProbeTLSEndpoint("127.0.0.1", pqcPort, "envoy", "/etc/envoy", "local_listener", TLSProbeOptions{
		RootCAs:    pki.rootPool,
		ServerName: "pqc-gateway.internal",
		Now:        now,
	})
	if !ok {
		t.Fatal("ProbeTLSEndpoint failed for hybrid PQC server")
	}
	if pqcCI.KeyExchangeGroup != "X25519MLKEM768" {
		t.Fatalf("KeyExchangeGroup = %q, want X25519MLKEM768", pqcCI.KeyExchangeGroup)
	}
	if !pqcCI.HybridPQC {
		t.Fatalf("expected HybridPQC=true, got %+v", pqcCI)
	}
	if pqcCI.QuantumStatus != "quantum_safe" {
		t.Fatalf("QuantumStatus = %q, want quantum_safe", pqcCI.QuantumStatus)
	}
	if !pqcCI.ChainVerified || pqcCI.ChainLength != 2 || pqcCI.ChainError != "" {
		t.Fatalf("expected verified 2-cert chain, got verified=%v len=%d err=%q", pqcCI.ChainVerified, pqcCI.ChainLength, pqcCI.ChainError)
	}
	if pqcCI.HopScope != "local_listener" {
		t.Fatalf("HopScope = %q, want local_listener", pqcCI.HopScope)
	}

	// Verify CycloneDX 1.6 CBOM properties emitted for hybrid PQC endpoint
	cbomComps := ExtractCBOMComponents([]model.TLSCertInfo{pqcCI}, nil)
	var foundProto, foundKex, foundCert bool
	for _, comp := range cbomComps {
		switch comp.GetProperty("karon:cbom_asset_type") {
		case "protocol":
			foundProto = true
			if comp.GetProperty("karon:quantum_status") != "quantum_safe" {
				t.Errorf("protocol quantum_status = %q, want quantum_safe", comp.GetProperty("karon:quantum_status"))
			}
			if comp.GetProperty("karon:tls_key_exchange") != "X25519MLKEM768" {
				t.Errorf("karon:tls_key_exchange = %q, want X25519MLKEM768", comp.GetProperty("karon:tls_key_exchange"))
			}
			if comp.GetProperty("karon:tls_hybrid_pqc") != "true" {
				t.Errorf("karon:tls_hybrid_pqc = %q, want true", comp.GetProperty("karon:tls_hybrid_pqc"))
			}
			if comp.GetProperty("karon:tls_chain_verified") != "true" || comp.GetProperty("karon:tls_chain_length") != "2" {
				t.Errorf("unexpected chain props on protocol: %+v", comp.Properties)
			}
			if comp.GetProperty("karon:tls_hop_scope") != "local_listener" {
				t.Errorf("karon:tls_hop_scope = %q, want local_listener", comp.GetProperty("karon:tls_hop_scope"))
			}
		case "algorithm":
			if comp.Name == "X25519MLKEM768" {
				foundKex = true
				if comp.GetProperty("karon:quantum_status") != "quantum_safe" {
					t.Errorf("X25519MLKEM768 algo quantum_status = %q, want quantum_safe", comp.GetProperty("karon:quantum_status"))
				}
				if comp.CryptoProperties == nil || comp.CryptoProperties.AlgorithmProperties == nil || comp.CryptoProperties.AlgorithmProperties.Primitive != "kem" {
					t.Errorf("expected KEM primitive for X25519MLKEM768, got %+v", comp.CryptoProperties)
				}
			}
		case "certificate":
			foundCert = true
			if comp.GetProperty("karon:tls_key_exchange") != "X25519MLKEM768" || comp.GetProperty("karon:tls_hybrid_pqc") != "true" {
				t.Errorf("expected TLS probe props on cert component: %+v", comp.Properties)
			}
		}
	}
	if !foundProto || !foundKex || !foundCert {
		t.Fatalf("expected protocol (%v), kex (%v), and cert (%v) CBOM assets", foundProto, foundKex, foundCert)
	}

	// 2. Classical X25519 and P-256 servers
	for _, tc := range []struct {
		curve tls.CurveID
		want  string
	}{
		{tls.X25519, "X25519"},
		{tls.CurveP256, "P-256"},
	} {
		port, _, stop := startInProcessTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{pki.leafTLS},
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tc.curve},
		})
		ci, ok := ProbeTLSEndpoint("127.0.0.1", port, "nginx", "/etc/nginx", "local_listener", TLSProbeOptions{
			RootCAs:    pki.rootPool,
			ServerName: "pqc-gateway.internal",
			Now:        now,
		})
		stop()
		if !ok {
			t.Fatalf("ProbeTLSEndpoint failed for %s server", tc.want)
		}
		if ci.KeyExchangeGroup != tc.want {
			t.Errorf("KeyExchangeGroup = %q, want %s", ci.KeyExchangeGroup, tc.want)
		}
		if ci.HybridPQC {
			t.Errorf("expected HybridPQC=false for %s", tc.want)
		}
		if ci.QuantumStatus != "quantum_vulnerable" {
			t.Errorf("QuantumStatus = %q, want quantum_vulnerable for %s", ci.QuantumStatus, tc.want)
		}
	}
}

func TestV230TLSProbeTrustAnchorChainVerification(t *testing.T) {
	now := time.Now().UTC()
	pki := makeTestPKIBundle(t, now)

	// Self-signed cert: still observed, ChainVerified=false, ChainError="self_signed"
	selfPort, _, stopSelf := startInProcessTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{pki.selfTLS},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	})
	defer stopSelf()

	selfCI, ok := ProbeTLSEndpoint("127.0.0.1", selfPort, "internal-api", "", "local_listener", TLSProbeOptions{
		RootCAs: pki.rootPool,
		Now:     now,
	})
	if !ok {
		t.Fatal("expected self-signed endpoint to still be observed")
	}
	if selfCI.ChainVerified || selfCI.ChainLength != 1 || selfCI.ChainError != "self_signed" {
		t.Fatalf("unexpected self-signed chain status: verified=%v len=%d err=%q", selfCI.ChainVerified, selfCI.ChainLength, selfCI.ChainError)
	}

	// Expired cert signed by trusted CA: ChainVerified=false, ChainError="expired"
	expPort, _, stopExp := startInProcessTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{pki.expiredTL},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	})
	defer stopExp()

	expCI, ok := ProbeTLSEndpoint("127.0.0.1", expPort, "expired-api", "", "local_listener", TLSProbeOptions{
		RootCAs:    pki.rootPool,
		ServerName: "pqc-gateway.internal",
		Now:        now,
	})
	if !ok {
		t.Fatal("expected expired endpoint to still be observed")
	}
	if expCI.ChainVerified || expCI.ChainError != "expired" {
		t.Fatalf("unexpected expired chain status: verified=%v err=%q", expCI.ChainVerified, expCI.ChainError)
	}

	// Hostname mismatch against valid CA-signed cert
	validPort, _, stopValid := startInProcessTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{pki.leafTLS},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	})
	defer stopValid()

	mismatchCI, ok := ProbeTLSEndpoint("127.0.0.1", validPort, "api", "", "local_listener", TLSProbeOptions{
		RootCAs:    pki.rootPool,
		ServerName: "wrong-service.internal",
		Now:        now,
	})
	if !ok {
		t.Fatal("expected hostname-mismatched endpoint to still be observed")
	}
	if mismatchCI.ChainVerified || mismatchCI.ChainError != "hostname_mismatch" {
		t.Fatalf("unexpected hostname mismatch status: verified=%v err=%q", mismatchCI.ChainVerified, mismatchCI.ChainError)
	}

	// Unknown authority (CA-signed cert verified against an empty root pool)
	emptyRoots := x509.NewCertPool()
	unkCI, ok := ProbeTLSEndpoint("127.0.0.1", validPort, "api", "", "local_listener", TLSProbeOptions{
		RootCAs:    emptyRoots,
		ServerName: "pqc-gateway.internal",
		Now:        now,
	})
	if !ok {
		t.Fatal("expected unknown-authority endpoint to still be observed")
	}
	if unkCI.ChainVerified || unkCI.ChainError != "unknown_authority" {
		t.Fatalf("unexpected unknown_authority status: verified=%v err=%q", unkCI.ChainVerified, unkCI.ChainError)
	}
}

func TestV230TLSOptInLegacyAndClassicalFallbackProbing(t *testing.T) {
	now := time.Now().UTC()
	pki := makeTestPKIBundle(t, now)

	// Server accepts TLS 1.1 through TLS 1.3 (primary negotiates TLS 1.3 + X25519MLKEM768,
	// while legacy TLS 1.1 and classical X25519 fallbacks are also accepted).
	port, handshakes, stop := startInProcessTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{pki.leafTLS},
		MinVersion:       tls.VersionTLS11,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		CipherSuites:     allLegacyProbeCipherSuites(),
	})
	defer stop()

	// 1. Default (ProbeFallback: false): MUST skip secondary fallback probes!
	ciNoFallback, ok := ProbeTLSEndpoint("127.0.0.1", port, "legacy-gw", "", "local_listener", TLSProbeOptions{
		RootCAs:       pki.rootPool,
		ServerName:    "pqc-gateway.internal",
		ProbeFallback: false,
		Now:           now,
	})
	if !ok {
		t.Fatal("ProbeTLSEndpoint failed with ProbeFallback=false")
	}
	if ciNoFallback.LegacyTLSFallback || ciNoFallback.LegacyTLSVersion != "" || ciNoFallback.ClassicalFallbackAllowed {
		t.Fatalf("fallback probe must be skipped when ProbeFallback=false: %+v", ciNoFallback)
	}
	if got := handshakes.Load(); got != 1 {
		t.Fatalf("expected exactly 1 handshake when ProbeFallback=false, got %d", got)
	}

	// 2. Opt-in (ProbeFallback: true): proves TLS 1.1 legacy fallback & classical non-PQC fallback!
	ciFallback, ok := ProbeTLSEndpoint("127.0.0.1", port, "legacy-gw", "", "local_listener", TLSProbeOptions{
		RootCAs:       pki.rootPool,
		ServerName:    "pqc-gateway.internal",
		ProbeFallback: true,
		Now:           now,
	})
	if !ok {
		t.Fatal("ProbeTLSEndpoint failed with ProbeFallback=true")
	}
	if !ciFallback.LegacyTLSFallback || ciFallback.LegacyTLSVersion != "TLS 1.1" {
		t.Fatalf("expected LegacyTLSFallback=true TLS 1.1, got fallback=%v ver=%q", ciFallback.LegacyTLSFallback, ciFallback.LegacyTLSVersion)
	}
	if !ciFallback.ClassicalFallbackAllowed {
		t.Errorf("expected ClassicalFallbackAllowed=true, got false")
	}
	if ciFallback.QuantumStatus != "weak_classic" {
		t.Errorf("expected QuantumStatus=weak_classic when legacy TLS 1.1 fallback succeeds, got %q", ciFallback.QuantumStatus)
	}

	// Verify CBOM emits karon:tls_legacy_fallback=true and marks protocol weak_classic
	cbom := ExtractCBOMComponents([]model.TLSCertInfo{ciFallback}, nil)
	foundLegacyProp := false
	for _, c := range cbom {
		if c.GetProperty("karon:cbom_asset_type") == "protocol" {
			if c.GetProperty("karon:tls_legacy_fallback") == "true" && c.GetProperty("karon:quantum_status") == "weak_classic" {
				foundLegacyProp = true
			}
		}
	}
	if !foundLegacyProp {
		t.Fatalf("expected protocol CBOM component with karon:tls_legacy_fallback=true and weak_classic")
	}
}

func TestV230TLSEastWestHopAndIMDSBlocking(t *testing.T) {
	now := time.Now().UTC()

	// Spin up an httptest TLS server on an ephemeral non-standard port
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tcpAddr, ok := srv.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected listener addr %T", srv.Listener.Addr())
	}
	ephemeralPort := uint32(tcpAddr.Port)
	srvRoots := x509.NewCertPool()
	srvRoots.AddCert(srv.Certificate())

	// IMDS and metadata endpoints MUST be strictly blocked at every layer
	for _, blocked := range []string{
		"169.254.169.254",
		"169.254.170.2",
		"fd00:ec2::254",
		"[fd00:ec2::254]",
		"metadata.google.internal",
		"metadata.goog",
	} {
		if !IsBlockedTLSTarget(blocked) {
			t.Errorf("IsBlockedTLSTarget(%q) = false, want true", blocked)
		}
		if isAllowedEastWestTarget(blocked) {
			t.Errorf("isAllowedEastWestTarget(%q) = true, want false", blocked)
		}
		if _, ok := ProbeTLSEndpoint(blocked, 443, "curl", "", "east_west_hop", TLSProbeOptions{Timeout: 200 * time.Millisecond}); ok {
			t.Errorf("ProbeTLSEndpoint(%q) succeeded, must be blocked", blocked)
		}
	}
	if isAllowedEastWestTarget("8.8.8.8") {
		t.Errorf("public IP 8.8.8.8 must not be probed as east-west hop")
	}

	// CollectTLSCertsWithOptions discovers the ephemeral east-west HTTPS hop while skipping IMDS & public IPs
	procs := []model.ProcessInfo{
		{
			PID:     4242,
			Name:    "orders-api",
			Runtime: "go",
			OutboundConns: []model.OutboundConnection{
				{RemoteIP: "169.254.169.254", RemotePort: 443, Protocol: "https"},
				{RemoteIP: "fd00:ec2::254", RemotePort: 443, Protocol: "https"},
				{RemoteIP: "127.0.0.1", RemotePort: ephemeralPort, Protocol: "https"},
			},
		},
	}

	certs := CollectTLSCertsWithOptions(procs, TLSProbeOptions{
		EnableLoopbackProbe: false,
		EnableEastWestProbe: true,
		RootCAs:             srvRoots,
		Now:                 now,
	})
	if len(certs) != 1 {
		t.Fatalf("expected 1 east-west hop cert, got %d: %+v", len(certs), certs)
	}
	c := certs[0]
	if c.Port != ephemeralPort || c.HopScope != "east_west_hop" || c.Source != "east-west-tls" {
		t.Fatalf("unexpected east-west hop cert metadata: %+v", c)
	}
	if !c.ChainVerified {
		t.Fatalf("expected httptest server cert chain verified with injected RootCAs, got err=%q", c.ChainError)
	}
}

func TestV230ProbeTLSFallbackConfigAndEnv(t *testing.T) {
	t.Setenv("KARON_PROBE_TLS_FALLBACK", "")
	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Scan.ProbeTLSFallback {
		t.Fatal("expected ProbeTLSFallback=false by default")
	}

	t.Setenv("KARON_PROBE_TLS_FALLBACK", "true")
	cfgEnv, err := LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if !cfgEnv.Scan.ProbeTLSFallback {
		t.Fatal("expected KARON_PROBE_TLS_FALLBACK=true to enable Scan.ProbeTLSFallback")
	}

	t.Setenv("KARON_PROBE_TLS_FALLBACK", "")
	yamlPath := filepath.Join(t.TempDir(), "agent.yaml")
	if err := os.WriteFile(yamlPath, []byte("scan:\n  probe_tls_fallback: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgYAML, err := LoadConfig(yamlPath)
	if err != nil {
		t.Fatal(err)
	}
	if !cfgYAML.Scan.ProbeTLSFallback {
		t.Fatal("expected scan.probe_tls_fallback: true in YAML to enable Scan.ProbeTLSFallback")
	}
}
