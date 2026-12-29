package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func makeEnrollTestCA(t *testing.T) (*ecdsa.PrivateKey, *x509.Certificate, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Karon Test CA"},
		NotBefore:             time.Now().UTC().Add(-time.Hour),
		NotAfter:              time.Now().UTC().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return caKey, parsed, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func signEnrollTestCSR(t *testing.T, csrPEM []byte, caKey *ecdsa.PrivateKey, caCert *x509.Certificate, serial int64, notAfter time.Time) []byte {
	t.Helper()
	blk, _ := pem.Decode(csrPEM)
	if blk == nil {
		t.Fatal("failed to decode CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		t.Fatalf("parse CSR: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("CSR signature invalid: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      csr.Subject,
		NotBefore:    time.Now().UTC().Add(-time.Minute),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caKey)
	if err != nil {
		t.Fatalf("sign CSR: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestGenerateAgentCSR(t *testing.T) {
	cases := []struct {
		name   string
		inCN   string
		wantCN string
	}{
		{"normal host", "agent:prod-web-01", "agent:prod-web-01"},
		{"trimmed whitespace", "  agent:edge-02 \t ", "agent:edge-02"},
		{"empty fallback", "   ", "agent:unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			keyPEM, csrPEM, err := GenerateAgentCSR(tc.inCN)
			if err != nil {
				t.Fatalf("GenerateAgentCSR(%q) error: %v", tc.inCN, err)
			}
			keyBlk, _ := pem.Decode(keyPEM)
			if keyBlk == nil || keyBlk.Type != "EC PRIVATE KEY" {
				t.Fatalf("expected EC PRIVATE KEY PEM block, got %v", keyBlk)
			}
			priv, err := x509.ParseECPrivateKey(keyBlk.Bytes)
			if err != nil {
				t.Fatalf("ParseECPrivateKey: %v", err)
			}
			if priv.Curve != elliptic.P256() {
				t.Fatalf("expected P-256 key, got %v", priv.Curve)
			}
			csrBlk, _ := pem.Decode(csrPEM)
			if csrBlk == nil || csrBlk.Type != "CERTIFICATE REQUEST" {
				t.Fatalf("expected CERTIFICATE REQUEST PEM block, got %v", csrBlk)
			}
			csr, err := x509.ParseCertificateRequest(csrBlk.Bytes)
			if err != nil {
				t.Fatalf("ParseCertificateRequest: %v", err)
			}
			if err := csr.CheckSignature(); err != nil {
				t.Fatalf("CSR signature verification failed: %v", err)
			}
			if csr.Subject.CommonName != tc.wantCN {
				t.Fatalf("CSR CN = %q, want %q", csr.Subject.CommonName, tc.wantCN)
			}
			if len(csr.Subject.Organization) != 1 || csr.Subject.Organization[0] != "Karon Agent" {
				t.Fatalf("CSR Organization = %v, want [Karon Agent]", csr.Subject.Organization)
			}
			csrPub, ok := csr.PublicKey.(*ecdsa.PublicKey)
			if !ok || !csrPub.Equal(&priv.PublicKey) {
				t.Fatal("CSR public key does not match generated private key")
			}
		})
	}
}

func TestEnrollAgentLifecycleAndErrorPaths(t *testing.T) {
	caKey, caCert, caPEM := makeEnrollTestCA(t)

	// 1. Validation errors: missing token / missing enrollDir
	if _, err := EnrollAgent(context.Background(), "https://karon.test", "   ", "host-1", t.TempDir(), nil); err == nil {
		t.Fatal("expected error for missing token")
	}
	if _, err := EnrollAgent(context.Background(), "https://karon.test", "tok-1", "host-1", "  ", nil); err == nil {
		t.Fatal("expected error for missing enrollDir")
	}

	// 2. Full success with CA PEM + verify 0600 permissions on client.key & matching keypair
	enrollDir := filepath.Join(t.TempDir(), "pki")
	notAfter := time.Now().UTC().Add(90 * 24 * time.Hour).Truncate(time.Second)
	var gotPath, gotToken, gotHostname string
	httpClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			gotPath = req.URL.Path
			var body struct {
				Token    string `json:"token"`
				Hostname string `json:"hostname"`
				CSRPEM   string `json:"csr_pem"`
			}
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				t.Fatalf("decode enroll request: %v", err)
			}
			gotToken = body.Token
			gotHostname = body.Hostname
			signed := signEnrollTestCSR(t, []byte(body.CSRPEM), caKey, caCert, 201, notAfter)
			rec := httptest.NewRecorder()
			_ = json.NewEncoder(rec).Encode(map[string]string{
				"client_cert_pem": string(signed),
				"ca_cert_pem":     string(caPEM),
				"common_name":     "agent:web-01",
				"not_after":       notAfter.Format(time.RFC3339),
				"app_name":        "checkout",
				"environment":     "prod",
				"team":            "payments",
			})
			return rec.Result(), nil
		}),
	}
	res, err := EnrollAgent(context.Background(), "https://karon.test///", " tok-abc ", " web-01 ", enrollDir, httpClient)
	if err != nil {
		t.Fatalf("EnrollAgent success case failed: %v", err)
	}
	if gotPath != "/api/v1/enrollment/enroll" || gotToken != "tok-abc" || gotHostname != "web-01" {
		t.Fatalf("unexpected enroll request: path=%q token=%q hostname=%q", gotPath, gotToken, gotHostname)
	}
	if res.CommonName != "agent:web-01" || !res.NotAfter.Equal(notAfter) || res.AppName != "checkout" || res.Environment != "prod" || res.Team != "payments" {
		t.Fatalf("unexpected EnrollResult: %+v", res)
	}
	if res.CACertPath != filepath.Join(enrollDir, "ca.crt") {
		t.Fatalf("CACertPath = %q, want ca.crt", res.CACertPath)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(res.ClientKeyPath)
		if err != nil {
			t.Fatalf("stat client.key: %v", err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("client.key mode = %o, want 0600", st.Mode().Perm())
		}
	}
	// Verify enrolled client.crt + client.key form a valid TLS keypair
	if _, err := NewClientWithTLS("https://karon.test", "", TLSConfig{
		CACert:     res.CACertPath,
		ClientCert: res.ClientCertPath,
		ClientKey:  res.ClientKeyPath,
	}); err != nil {
		t.Fatalf("NewClientWithTLS with enrolled PKI failed: %v", err)
	}

	// 3. Success without CA PEM & empty hostname fallback ("agent:karon-host")
	noCADir := t.TempDir()
	noCAClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			var body struct {
				CSRPEM string `json:"csr_pem"`
			}
			_ = json.NewDecoder(req.Body).Decode(&body)
			blk, _ := pem.Decode([]byte(body.CSRPEM))
			csr, _ := x509.ParseCertificateRequest(blk.Bytes)
			if csr.Subject.CommonName != "agent:karon-host" {
				t.Errorf("expected fallback CN agent:karon-host, got %q", csr.Subject.CommonName)
			}
			signed := signEnrollTestCSR(t, []byte(body.CSRPEM), caKey, caCert, 202, notAfter)
			rec := httptest.NewRecorder()
			_ = json.NewEncoder(rec).Encode(map[string]string{
				"client_cert_pem": string(signed),
				"common_name":     csr.Subject.CommonName,
			})
			return rec.Result(), nil
		}),
	}
	resNoCA, err := EnrollAgent(context.Background(), "https://karon.test", "tok-2", "", noCADir, noCAClient)
	if err != nil {
		t.Fatalf("EnrollAgent without CA failed: %v", err)
	}
	if resNoCA.CACertPath != "" {
		t.Fatalf("expected empty CACertPath when server omits ca_cert_pem, got %q", resNoCA.CACertPath)
	}

	// 4. Error paths: HTTP 403, malformed JSON, missing client_cert_pem, transport error, bad URL
	errCases := []struct {
		name      string
		serverURL string
		rt        roundTripFunc
	}{
		{
			name:      "http 403",
			serverURL: "https://karon.test",
			rt: func(*http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				rec.WriteHeader(http.StatusForbidden)
				_, _ = rec.WriteString("expired bootstrap token")
				return rec.Result(), nil
			},
		},
		{
			name:      "malformed json",
			serverURL: "https://karon.test",
			rt: func(*http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				_, _ = rec.WriteString("{not-json")
				return rec.Result(), nil
			},
		},
		{
			name:      "missing client_cert_pem",
			serverURL: "https://karon.test",
			rt: func(*http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				_, _ = rec.WriteString(`{"common_name":"agent:x"}`)
				return rec.Result(), nil
			},
		},
		{
			name:      "transport failure",
			serverURL: "https://karon.test",
			rt: func(*http.Request) (*http.Response, error) {
				return nil, errors.New("connection refused")
			},
		},
		{
			name:      "invalid server url",
			serverURL: "http://[::1]:badport",
			rt: func(*http.Request) (*http.Response, error) {
				return nil, nil
			},
		},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := EnrollAgent(context.Background(), tc.serverURL, "tok", "host", t.TempDir(), &http.Client{Transport: tc.rt}); err == nil {
				t.Fatalf("expected error for case %s", tc.name)
			}
		})
	}
}

func TestCertNeedsRotationCases(t *testing.T) {
	dir := t.TempDir()
	caKey, caCert, caPEM := makeEnrollTestCA(t)

	writeCert := func(name, cn string, notAfter time.Time) string {
		_, csrPEM, err := GenerateAgentCSR(cn)
		if err != nil {
			t.Fatal(err)
		}
		certPEM := signEnrollTestCSR(t, csrPEM, caKey, caCert, 301, notAfter)
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, certPEM, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Valid fresh cert (60d left, 14d window -> false)
	freshPath := writeCert("fresh.crt", "agent:fresh", time.Now().UTC().Add(60*24*time.Hour))
	needs, exp, cn, err := CertNeedsRotation(freshPath, 14*24*time.Hour)
	if err != nil || needs || cn != "agent:fresh" || exp.IsZero() {
		t.Fatalf("fresh cert: needs=%v cn=%q err=%v", needs, cn, err)
	}

	// Default renewBefore <= 0 uses 14d window
	expiring10d := writeCert("exp10d.crt", "agent:exp10d", time.Now().UTC().Add(10*24*time.Hour))
	needs, _, cn, err = CertNeedsRotation(expiring10d, 0)
	if err != nil || !needs || cn != "agent:exp10d" {
		t.Fatalf("expiring 10d cert with default 14d window: needs=%v cn=%q err=%v", needs, cn, err)
	}

	// Already expired cert -> true
	expiredPath := writeCert("expired.crt", "agent:expired", time.Now().UTC().Add(-2*time.Hour))
	needs, _, _, err = CertNeedsRotation(expiredPath, time.Hour)
	if err != nil || !needs {
		t.Fatalf("expired cert: needs=%v err=%v", needs, err)
	}

	// Multi-PEM file: non-cert block + corrupted CERTIFICATE block + valid leaf CERTIFICATE + CA cert
	keyPEM, csrPEM, err := GenerateAgentCSR("agent:multi")
	if err != nil {
		t.Fatal(err)
	}
	leafPEM := signEnrollTestCSR(t, csrPEM, caKey, caCert, 302, time.Now().UTC().Add(5*24*time.Hour))
	corruptCertBlock := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not-der")})
	multiPath := filepath.Join(dir, "multi.pem")
	var buf bytes.Buffer
	buf.Write(keyPEM)
	buf.Write(corruptCertBlock)
	buf.Write(leafPEM)
	buf.Write(caPEM)
	if err := os.WriteFile(multiPath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	needs, _, cn, err = CertNeedsRotation(multiPath, 14*24*time.Hour)
	if err != nil || !needs || cn != "agent:multi" {
		t.Fatalf("multi-PEM cert: needs=%v cn=%q err=%v", needs, cn, err)
	}

	// Malformed PEM and missing file
	badPath := filepath.Join(dir, "bad.crt")
	if err := os.WriteFile(badPath, []byte("not a pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := CertNeedsRotation(badPath, time.Hour); err == nil {
		t.Fatal("expected error for malformed PEM")
	}
	if _, _, _, err := CertNeedsRotation(filepath.Join(dir, "nope.crt"), time.Hour); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestRotateAgentCertIfNeededFullLifecycle(t *testing.T) {
	caKey, caCert, caPEM := makeEnrollTestCA(t)

	// 1. Nil client / empty enrollDir / missing cert -> no-op
	if rotated, err := RotateAgentCertIfNeeded(context.Background(), nil, t.TempDir(), time.Hour); rotated || err != nil {
		t.Fatalf("nil client: rotated=%v err=%v", rotated, err)
	}
	if rotated, err := RotateAgentCertIfNeeded(context.Background(), NewClient("https://karon.test", ""), " ", time.Hour); rotated || err != nil {
		t.Fatalf("empty dir: rotated=%v err=%v", rotated, err)
	}
	if rotated, err := RotateAgentCertIfNeeded(context.Background(), NewClient("https://karon.test", ""), t.TempDir(), time.Hour); rotated || err != nil {
		t.Fatalf("missing cert: rotated=%v err=%v", rotated, err)
	}

	// 2. Fresh cert -> no-op without calling server
	freshDir := t.TempDir()
	key1, csr1, err := GenerateAgentCSR("agent:rot-host")
	if err != nil {
		t.Fatal(err)
	}
	freshCert := signEnrollTestCSR(t, csr1, caKey, caCert, 401, time.Now().UTC().Add(60*24*time.Hour))
	if err := os.WriteFile(filepath.Join(freshDir, "client.key"), key1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(freshDir, "client.crt"), freshCert, 0o644); err != nil {
		t.Fatal(err)
	}
	called := false
	freshClient := NewClient("https://karon.test", "k-api")
	freshClient.httpClient = &http.Client{
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			called = true
			return nil, errors.New("should not be called")
		}),
	}
	if rotated, err := RotateAgentCertIfNeeded(context.Background(), freshClient, freshDir, 14*24*time.Hour); rotated || err != nil {
		t.Fatalf("fresh cert should be no-op: rotated=%v err=%v", rotated, err)
	}
	if called {
		t.Fatal("server was called even though cert was fresh")
	}

	// 3. Expiring cert -> rotates, writes 0600 key, and hot-reloads client TLS GetClientCertificate
	rotDir := t.TempDir()
	keyExp, csrExp, err := GenerateAgentCSR("agent:rot-live")
	if err != nil {
		t.Fatal(err)
	}
	expCert := signEnrollTestCSR(t, csrExp, caKey, caCert, 402, time.Now().UTC().Add(2*time.Hour))
	if err := os.WriteFile(filepath.Join(rotDir, "client.key"), keyExp, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rotDir, "client.crt"), expCert, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rotDir, "ca.crt"), caPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	tlsClient, err := NewClientWithTLS("https://karon.test", "api-tok-rot", TLSConfig{
		CACert:     filepath.Join(rotDir, "ca.crt"),
		ClientCert: filepath.Join(rotDir, "client.crt"),
		ClientKey:  filepath.Join(rotDir, "client.key"),
	})
	if err != nil {
		t.Fatalf("NewClientWithTLS: %v", err)
	}
	origTransport := tlsClient.httpClient.Transport.(*http.Transport)
	// Confirm before rotation, GetClientCertificate returns serial 402
	beforeTLS, err := origTransport.TLSClientConfig.GetClientCertificate(nil)
	if err != nil {
		t.Fatalf("GetClientCertificate before rotation: %v", err)
	}
	beforeX509, _ := x509.ParseCertificate(beforeTLS.Certificate[0])
	if beforeX509.SerialNumber.Int64() != 402 {
		t.Fatalf("expected initial serial 402, got %d", beforeX509.SerialNumber.Int64())
	}

	var gotAuth string
	tlsClient.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			gotAuth = req.Header.Get("Authorization")
			if req.URL.Path != "/api/v1/enrollment/rotate" {
				t.Errorf("unexpected path %q", req.URL.Path)
			}
			var body struct {
				CSRPEM string `json:"csr_pem"`
			}
			_ = json.NewDecoder(req.Body).Decode(&body)
			signed := signEnrollTestCSR(t, []byte(body.CSRPEM), caKey, caCert, 403, time.Now().UTC().Add(90*24*time.Hour))
			rec := httptest.NewRecorder()
			_ = json.NewEncoder(rec).Encode(map[string]string{
				"client_cert_pem": string(signed),
				"ca_cert_pem":     string(caPEM),
				"common_name":     "agent:rot-live",
				"not_after":       time.Now().UTC().Add(90 * 24 * time.Hour).Format(time.RFC3339),
			})
			return rec.Result(), nil
		}),
	}
	rotated, err := RotateAgentCertIfNeeded(context.Background(), tlsClient, rotDir, 14*24*time.Hour)
	if err != nil || !rotated {
		t.Fatalf("expected rotation success, got rotated=%v err=%v", rotated, err)
	}
	if gotAuth != "Bearer api-tok-rot" {
		t.Fatalf("expected Bearer auth header on rotate, got %q", gotAuth)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(filepath.Join(rotDir, "client.key"))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("rotated client.key mode = %o err=%v, want 0600", st.Mode().Perm(), err)
		}
	}
	// Confirm hot-reloading GetClientCertificate on the original mTLS Transport now serves serial 403!
	afterTLS, err := origTransport.TLSClientConfig.GetClientCertificate(nil)
	if err != nil {
		t.Fatalf("GetClientCertificate after rotation: %v", err)
	}
	afterX509, _ := x509.ParseCertificate(afterTLS.Certificate[0])
	if afterX509.SerialNumber.Int64() != 403 {
		t.Fatalf("expected hot-reloaded serial 403, got %d", afterX509.SerialNumber.Int64())
	}
	// Second check immediately after rotation must be a no-op (fresh 90d cert)
	needs, _, _, err := CertNeedsRotation(filepath.Join(rotDir, "client.crt"), 14*24*time.Hour)
	if err != nil || needs {
		t.Fatalf("rotated cert should no longer need rotation: needs=%v err=%v", needs, err)
	}

	// 4. Server error paths: HTTP 500, malformed JSON, transport error preserve existing key/cert
	errDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(errDir, "client.key"), keyExp, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(errDir, "client.crt"), expCert, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		rt   roundTripFunc
	}{
		{"http 500", func(*http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusInternalServerError)
			_, _ = rec.WriteString("ca offline")
			return rec.Result(), nil
		}},
		{"bad json", func(*http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			_, _ = rec.WriteString("{bad")
			return rec.Result(), nil
		}},
		{"network error", func(*http.Request) (*http.Response, error) {
			return nil, errors.New("dial timeout")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := NewClient("https://karon.test", "")
			c.httpClient = &http.Client{Transport: tc.rt}
			rot, err := RotateAgentCertIfNeeded(context.Background(), c, errDir, 14*24*time.Hour)
			if rot || err == nil {
				t.Fatalf("expected error on %s, got rot=%v err=%v", tc.name, rot, err)
			}
			gotKey, _ := os.ReadFile(filepath.Join(errDir, "client.key"))
			gotCert, _ := os.ReadFile(filepath.Join(errDir, "client.crt"))
			if !bytes.Equal(gotKey, keyExp) || !bytes.Equal(gotCert, expCert) {
				t.Fatalf("%s modified existing key/cert on error", tc.name)
			}
		})
	}
	_ = strings.TrimSpace
}
