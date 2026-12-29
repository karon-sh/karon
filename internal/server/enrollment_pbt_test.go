package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"
)

func mustMakeTestCSR(tb testing.TB, cn string) []byte {
	tb.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatalf("GenerateKey: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn},
	}, key)
	if err != nil {
		tb.Fatalf("CreateCertificateRequest: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

type enrollTokenModel struct {
	raw      string
	hash     string
	tenantID string
	maxUses  int
	used     int
	expired  bool
	revoked  bool
}

type enrollmentStateMachine struct {
	store      *Store
	srv        *Server
	ca         *EnrollmentCA
	csrs       map[string][]byte // hostname -> CSR PEM
	tokens     []*enrollTokenModel
	issuedCert []*x509.Certificate
	ops        int
	dirty      bool
}

func (m *enrollmentStateMachine) init(t *rapid.T, store *Store, ca *EnrollmentCA, csrs map[string][]byte) {
	m.store = store
	m.ca = ca
	m.csrs = csrs
	m.tokens = nil
	m.issuedCert = nil
	m.ops = 0
	m.dirty = false
	if _, err := m.store.exec(context.Background(), `DELETE FROM enrollment_tokens`); err != nil {
		t.Fatalf("reset enrollment_tokens: %v", err)
	}
	m.srv = NewServerWithOptions(m.store, NewCVEEnricher(m.store), ServerOptions{
		APIKey:       "rotate-api-key",
		EnrollmentCA: m.ca,
		TenantResolver: func(r *http.Request) string {
			return r.Header.Get("X-Tenant-ID")
		},
	})
	// Avoid tripping authLimiter during 100-iteration rapid trials
	m.srv.authLimiter = nil
}

func (m *enrollmentStateMachine) CreateToken(t *rapid.T) {
	if m.ops >= 10 {
		return
	}
	m.ops++
	m.dirty = true
	tid := rapid.SampledFrom([]string{"default", "acme-retail", "globex-bank"}).Draw(t, "tenant")
	maxUses := rapid.IntRange(1, 3).Draw(t, "maxUses")
	label := fmt.Sprintf("tok-%d", len(m.tokens))
	body := fmt.Sprintf(`{"label":%q,"app_name":"svc-api","environment":"prod","team":"platform","max_uses":%d,"ttl_minutes":30}`, label, maxUses)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/enrollment/tokens", strings.NewReader(body))
	req.Header.Set("X-Tenant-ID", tid)
	rec := httptest.NewRecorder()
	m.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("CreateToken returned %d: %s", rec.Code, rec.Body.String())
	}
	var resp EnrollmentTokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode token resp: %v", err)
	}
	if resp.MaxUses != maxUses || !strings.HasPrefix(resp.Token, "krn_enroll_") {
		t.Fatalf("unexpected token resp: %+v", resp)
	}
	m.tokens = append(m.tokens, &enrollTokenModel{
		raw:      resp.Token,
		hash:     resp.TokenHash,
		tenantID: tid,
		maxUses:  maxUses,
	})
}

func (m *enrollmentStateMachine) ExpireOrRevokeToken(t *rapid.T) {
	if m.ops >= 10 || len(m.tokens) == 0 {
		return
	}
	m.ops++
	m.dirty = true
	idx := rapid.IntRange(0, len(m.tokens)-1).Draw(t, "tokIdx")
	tok := m.tokens[idx]
	if rapid.Bool().Draw(t, "expireInsteadOfRevoke") {
		past := time.Now().UTC().Add(-10 * time.Minute).Format(time.RFC3339)
		if _, err := m.store.exec(context.Background(), `UPDATE enrollment_tokens SET expires_at = ? WHERE token_hash = ?`, past, tok.hash); err != nil {
			t.Fatalf("expire token: %v", err)
		}
		tok.expired = true
	} else {
		if _, err := m.store.exec(context.Background(), `UPDATE enrollment_tokens SET revoked = 1 WHERE token_hash = ?`, tok.hash); err != nil {
			t.Fatalf("revoke token: %v", err)
		}
		tok.revoked = true
	}
}

func (m *enrollmentStateMachine) EnrollHost(t *rapid.T) {
	if m.ops >= 10 || len(m.tokens) == 0 {
		return
	}
	m.ops++
	m.dirty = true
	idx := rapid.IntRange(0, len(m.tokens)-1).Draw(t, "enrollTokIdx")
	tok := m.tokens[idx]
	host := rapid.SampledFrom([]string{"host-a", "host-b", "host-c"}).Draw(t, "host")
	csr := m.csrs[host]

	payload, _ := json.Marshal(AgentEnrollRequest{
		Token:    tok.raw,
		Hostname: host,
		CSRPEM:   string(csr),
	})
	// Intentionally pass a DIFFERENT X-Tenant-ID header to verify token-bound tenant wins!
	req := httptest.NewRequest(http.MethodPost, "/api/v1/enrollment/enroll", bytes.NewReader(payload))
	req.Header.Set("X-Tenant-ID", "spoofed-tenant")
	rec := httptest.NewRecorder()
	m.srv.ServeHTTP(rec, req)

	shouldSucceed := !tok.expired && !tok.revoked && tok.used < tok.maxUses
	if !shouldSucceed {
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for unusable token (expired=%v revoked=%v used=%d/%d), got %d: %s",
				tok.expired, tok.revoked, tok.used, tok.maxUses, rec.Code, rec.Body.String())
		}
		return
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid enroll, got %d: %s", rec.Code, rec.Body.String())
	}
	tok.used++

	var resp AgentEnrollResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode enroll resp: %v", err)
	}
	blk, _ := pem.Decode([]byte(resp.ClientCertPEM))
	if blk == nil {
		t.Fatal("invalid PEM in enroll response")
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatalf("parse enrolled cert: %v", err)
	}
	wantCN := "agent:" + host
	if leaf.Subject.CommonName != wantCN {
		t.Fatalf("enrolled cert CN=%q, want %q", leaf.Subject.CommonName, wantCN)
	}
	probeReq := &http.Request{TLS: &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf, m.ca.Cert}}}}
	gotTenant, ok := VerifiedClientCertTenant(probeReq)
	if !ok || gotTenant != tok.tenantID {
		t.Fatalf("enrolled cert tenant OU=(%q,%v), want (%q,true)", gotTenant, ok, tok.tenantID)
	}
	m.issuedCert = append(m.issuedCert, leaf)
}

func (m *enrollmentStateMachine) RotateWithPinnedIdentity(t *rapid.T) {
	if m.ops >= 10 || len(m.issuedCert) == 0 {
		return
	}
	m.ops++
	m.dirty = true
	certIdx := rapid.IntRange(0, len(m.issuedCert)-1).Draw(t, "certIdx")
	peerCert := m.issuedCert[certIdx]
	peerReq := &http.Request{TLS: &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{peerCert, m.ca.Cert}}}}
	peerTenant, ok := VerifiedClientCertTenant(peerReq)
	if !ok {
		t.Fatalf("issued cert missing tenant OU: %v", peerCert.Subject.OrganizationalUnit)
	}

	// Adversarially submit a CSR claiming a DIFFERENT host CN and a DIFFERENT X-Tenant-ID header!
	forgedHost := rapid.SampledFrom([]string{"host-a", "host-b", "host-c"}).Draw(t, "forgedHost")
	forgedTenant := rapid.SampledFrom([]string{"default", "acme-retail", "globex-bank", "evil-corp"}).Draw(t, "forgedTenant")
	body, _ := json.Marshal(map[string]string{"csr_pem": string(m.csrs[forgedHost])})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/enrollment/rotate", bytes.NewReader(body))
	req.Header.Set("X-Tenant-ID", forgedTenant)
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{peerCert},
		VerifiedChains:   [][]*x509.Certificate{{peerCert, m.ca.Cert}},
	}
	rec := httptest.NewRecorder()
	m.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("mTLS rotation failed (%d): %s", rec.Code, rec.Body.String())
	}
	var resp AgentEnrollResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode([]byte(resp.ClientCertPEM))
	if blk == nil {
		t.Fatal("invalid rotated cert PEM")
	}
	rotated, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	// SECURITY INVARIANT: CN and tenant:<slug> OU MUST stay strictly pinned to peerCert!
	if rotated.Subject.CommonName != peerCert.Subject.CommonName {
		t.Fatalf("CN PINNING BYPASS: peer %q rotated into %q (forgedHost=%s)", peerCert.Subject.CommonName, rotated.Subject.CommonName, forgedHost)
	}
	rotProbe := &http.Request{TLS: &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{rotated, m.ca.Cert}}}}
	rotTenant, ok := VerifiedClientCertTenant(rotProbe)
	if !ok || rotTenant != peerTenant {
		t.Fatalf("TENANT OU PINNING BYPASS: peer tenant %q rotated into (%q,%v) (forgedTenant=%s)", peerTenant, rotTenant, ok, forgedTenant)
	}
}

func (m *enrollmentStateMachine) Check(t *rapid.T) {
	if !m.dirty {
		return
	}
	m.dirty = false
	m.checkAll(t)
}

func (m *enrollmentStateMachine) checkAll(t *rapid.T) {
	// Verify DB used_count matches model and never exceeds max_uses
	for _, tok := range m.tokens {
		var dbUsed, dbMax int
		if err := m.store.queryRow(context.Background(), `SELECT used_count, max_uses FROM enrollment_tokens WHERE token_hash = ?`, tok.hash).Scan(&dbUsed, &dbMax); err != nil {
			t.Fatalf("query token row: %v", err)
		}
		if dbUsed != tok.used || dbUsed > dbMax {
			t.Fatalf("token usage invariant violated: db=%d/%d model=%d/%d", dbUsed, dbMax, tok.used, tok.maxUses)
		}
	}
}

func TestEnrollment_StatefulTokenAndRotationPinningPBT(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	ca, _, err := GenerateSelfSignedEnrollmentCA("Karon PBT CA")
	if err != nil {
		t.Fatalf("GenerateSelfSignedEnrollmentCA: %v", err)
	}
	csrs := map[string][]byte{
		"host-a": mustMakeTestCSR(t, "agent:host-a"),
		"host-b": mustMakeTestCSR(t, "agent:host-b"),
		"host-c": mustMakeTestCSR(t, "agent:host-c"),
	}

	rapid.Check(t, func(rt *rapid.T) {
		sm := &enrollmentStateMachine{}
		sm.init(rt, store, ca, csrs)
		rt.Repeat(rapid.StateMachineActions(sm))
		sm.checkAll(rt)
	})
}

func TestEnrollmentFederationAndSCIMHandlerPaths(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	// 1. Enrollment handlers without CA configured return 503
	noCASrv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{})
	for _, path := range []string{"/api/v1/enrollment/enroll", "/api/v1/enrollment/rotate"} {
		rec := httptest.NewRecorder()
		noCASrv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`)))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("POST %s without CA returned %d, want 503", path, rec.Code)
		}
	}

	// 2. Enrollment with EnrollmentCAResolver, IngestAuthenticator rotation, empty hostname fallback, bad JSON & bad CSR
	caA, _, err := GenerateSelfSignedEnrollmentCA("Tenant-A CA")
	if err != nil {
		t.Fatal(err)
	}
	csrA := mustMakeTestCSR(t, "agent:api-rotated-box")
	cloudSrv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		EnrollmentCAResolver: func(ctx context.Context, tenantID string) (*EnrollmentCA, error) {
			if tenantID == "broken-tenant" {
				return nil, fmt.Errorf("ca unavailable")
			}
			return caA, nil
		},
		IngestAuthenticator: func(r *http.Request) (string, string, bool, string) {
			if r.Header.Get("Authorization") == "Bearer cloud-key-a" {
				return "tenant-a", "key:tenant-a", true, ""
			}
			return "", "", false, "bad cloud key"
		},
	})
	cloudSrv.authLimiter = nil

	// Bad JSON on enroll -> 400
	rec := httptest.NewRecorder()
	cloudSrv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/enrollment/enroll", strings.NewReader(`{bad`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("enroll bad JSON returned %d, want 400", rec.Code)
	}

	// Token with blank hostname defaults CN to agent:enrolled-host; bad CSR returns 400
	tok, err := store.CreateEnrollmentToken(WithTenant(context.Background(), "tenant-a"), EnrollmentTokenRequest{MaxUses: 2}, "admin", "https://karon.test")
	if err != nil {
		t.Fatal(err)
	}
	badCSRBody, _ := json.Marshal(AgentEnrollRequest{Token: tok.Token, Hostname: "", CSRPEM: "not-a-csr"})
	rec = httptest.NewRecorder()
	cloudSrv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/enrollment/enroll", bytes.NewReader(badCSRBody)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("enroll invalid CSR returned %d, want 400", rec.Code)
	}

	// Broken tenant CA returns 503
	brokenTok, err := store.CreateEnrollmentToken(WithTenant(context.Background(), "broken-tenant"), EnrollmentTokenRequest{MaxUses: 1}, "admin", "https://karon.test")
	if err != nil {
		t.Fatal(err)
	}
	brokenBody, _ := json.Marshal(AgentEnrollRequest{Token: brokenTok.Token, Hostname: "h1", CSRPEM: string(csrA)})
	rec = httptest.NewRecorder()
	cloudSrv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/enrollment/enroll", bytes.NewReader(brokenBody)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("enroll broken tenant CA returned %d, want 503", rec.Code)
	}

	// Rotate unauthenticated via IngestAuthenticator -> 401
	rec = httptest.NewRecorder()
	cloudSrv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/enrollment/rotate", strings.NewReader(`{}`)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth rotate returned %d, want 401", rec.Code)
	}

	// Rotate authenticated via IngestAuthenticator -> 200 and bad JSON -> 400
	badRotReq := httptest.NewRequest(http.MethodPost, "/api/v1/enrollment/rotate", strings.NewReader(`{bad`))
	badRotReq.Header.Set("Authorization", "Bearer cloud-key-a")
	rec = httptest.NewRecorder()
	cloudSrv.ServeHTTP(rec, badRotReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("rotate bad JSON returned %d, want 400", rec.Code)
	}

	rotBody, _ := json.Marshal(map[string]string{"csr_pem": string(csrA)})
	rotReq := httptest.NewRequest(http.MethodPost, "/api/v1/enrollment/rotate", bytes.NewReader(rotBody))
	rotReq.Header.Set("Authorization", "Bearer cloud-key-a")
	rec = httptest.NewRecorder()
	cloudSrv.ServeHTTP(rec, rotReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("rotate via IngestAuthenticator returned %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Federation handlers: API key check, invalid gzip, plain JSON, HMAC verification, invalid JSON, list enclaves
	fedSrv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		APIKey:           "fed-key",
		HubSigningSecret: "fed-hmac-secret",
	})
	rec = httptest.NewRecorder()
	fedSrv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/federation/rollup", strings.NewReader(`{}`)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("federation missing api key returned %d, want 401", rec.Code)
	}
	badGzReq := httptest.NewRequest(http.MethodPost, "/api/v1/federation/rollup", strings.NewReader("not-gzip"))
	badGzReq.Header.Set("Authorization", "Bearer fed-key")
	badGzReq.Header.Set("Content-Encoding", "gzip")
	rec = httptest.NewRecorder()
	fedSrv.ServeHTTP(rec, badGzReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("federation bad gzip returned %d, want 400", rec.Code)
	}
	// Valid gzip + valid HMAC + invalid JSON -> 400
	badJSON := []byte(`{not-json`)
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write(badJSON)
	_ = gz.Close()
	badJSONReq := httptest.NewRequest(http.MethodPost, "/api/v1/federation/rollup", &gzBuf)
	badJSONReq.Header.Set("Authorization", "Bearer fed-key")
	badJSONReq.Header.Set("Content-Encoding", "gzip")
	badJSONReq.Header.Set("X-Karon-Enclave-Signature", SignRollupHMAC("fed-hmac-secret", badJSON))
	rec = httptest.NewRecorder()
	fedSrv.ServeHTTP(rec, badJSONReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("federation invalid JSON returned %d, want 400", rec.Code)
	}
	// Plain (non-gzip) valid rollup -> 200
	plainBundle, _ := json.Marshal(EnclaveRollupBundle{
		EnclaveID:   "dmz-us-east",
		Region:      "us-east-1",
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		AppsCount:   0,
	})
	plainReq := httptest.NewRequest(http.MethodPost, "/api/v1/federation/rollup", bytes.NewReader(plainBundle))
	plainReq.Header.Set("Authorization", "Bearer fed-key")
	plainReq.Header.Set("X-Karon-Enclave-Signature", SignRollupHMAC("fed-hmac-secret", plainBundle))
	rec = httptest.NewRecorder()
	fedSrv.ServeHTTP(rec, plainReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("federation plain rollup returned %d: %s", rec.Code, rec.Body.String())
	}

	// 4. SCIM 2.0 handlers: disabled (503), full Users & Groups CRUD + error paths + parseSCIMBool
	rec = httptest.NewRecorder()
	noCASrv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/scim/v2/Users", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("SCIM disabled returned %d, want 503", rec.Code)
	}

	scimSrv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{SCIMToken: "scim-tok"})
	doSCIM := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer scim-tok")
		rr := httptest.NewRecorder()
		scimSrv.ServeHTTP(rr, req)
		return rr
	}
	if rr := doSCIM(http.MethodPost, "/scim/v2/Users", `{bad`); rr.Code != http.StatusBadRequest {
		t.Fatalf("SCIM create bad JSON = %d", rr.Code)
	}
	if rr := doSCIM(http.MethodGet, "/scim/v2/Users/nonexistent", ""); rr.Code != http.StatusNotFound {
		t.Fatalf("SCIM get missing user = %d", rr.Code)
	}
	createU := doSCIM(http.MethodPost, "/scim/v2/Users", `{"userName":"scim.full@acme.io","displayName":"Full User","active":true}`)
	if createU.Code != http.StatusCreated {
		t.Fatalf("SCIM create user = %d: %s", createU.Code, createU.Body.String())
	}
	var u SCIMUser
	_ = json.Unmarshal(createU.Body.Bytes(), &u)

	if rr := doSCIM(http.MethodGet, "/scim/v2/Users", ""); rr.Code != http.StatusOK {
		t.Fatalf("SCIM list users = %d", rr.Code)
	}
	if rr := doSCIM(http.MethodGet, "/scim/v2/Users/"+u.ID, ""); rr.Code != http.StatusOK {
		t.Fatalf("SCIM get user = %d", rr.Code)
	}
	if rr := doSCIM(http.MethodPut, "/scim/v2/Users/"+u.ID, `{"userName":"scim.full@acme.io","displayName":"Updated Name","active":true}`); rr.Code != http.StatusOK {
		t.Fatalf("SCIM put user = %d", rr.Code)
	}
	if rr := doSCIM(http.MethodPut, "/scim/v2/Users/"+u.ID, `{bad`); rr.Code != http.StatusBadRequest {
		t.Fatalf("SCIM put bad JSON = %d", rr.Code)
	}
	if rr := doSCIM(http.MethodPatch, "/scim/v2/Users/"+u.ID, `{bad`); rr.Code != http.StatusBadRequest {
		t.Fatalf("SCIM patch bad JSON = %d", rr.Code)
	}
	// No-op patch still returns existing user 200
	if rr := doSCIM(http.MethodPatch, "/scim/v2/Users/"+u.ID, `{"Operations":[{"op":"replace","path":"displayName","value":"x"}]}`); rr.Code != http.StatusOK {
		t.Fatalf("SCIM no-op patch = %d", rr.Code)
	}
	// No-op patch on missing user returns 404
	if rr := doSCIM(http.MethodPatch, "/scim/v2/Users/missing-id", `{"Operations":[]}`); rr.Code != http.StatusNotFound {
		t.Fatalf("SCIM patch missing user = %d", rr.Code)
	}

	// Groups CRUD
	if rr := doSCIM(http.MethodPost, "/scim/v2/Groups", `{bad`); rr.Code != http.StatusBadRequest {
		t.Fatalf("SCIM create group bad JSON = %d", rr.Code)
	}
	createG := doSCIM(http.MethodPost, "/scim/v2/Groups", `{"displayName":"karon-team-core","members":[{"value":"`+u.ID+`"}]}`)
	if createG.Code != http.StatusCreated {
		t.Fatalf("SCIM create group = %d: %s", createG.Code, createG.Body.String())
	}
	var g SCIMGroup
	_ = json.Unmarshal(createG.Body.Bytes(), &g)
	if rr := doSCIM(http.MethodGet, "/scim/v2/Groups", ""); rr.Code != http.StatusOK {
		t.Fatalf("SCIM list groups = %d", rr.Code)
	}
	if rr := doSCIM(http.MethodPut, "/scim/v2/Groups/"+g.ID, `{"displayName":"karon-team-core","members":[]}`); rr.Code != http.StatusOK {
		t.Fatalf("SCIM put group = %d", rr.Code)
	}
	if rr := doSCIM(http.MethodPut, "/scim/v2/Groups/"+g.ID, `{bad`); rr.Code != http.StatusBadRequest {
		t.Fatalf("SCIM put group bad JSON = %d", rr.Code)
	}
	if rr := doSCIM(http.MethodDelete, "/scim/v2/Groups/"+g.ID, ""); rr.Code != http.StatusNoContent {
		t.Fatalf("SCIM delete group = %d", rr.Code)
	}
	if rr := doSCIM(http.MethodDelete, "/scim/v2/Users/"+u.ID, ""); rr.Code != http.StatusNoContent {
		t.Fatalf("SCIM delete user = %d", rr.Code)
	}
	if _, ok := parseSCIMBool(123); ok {
		t.Fatal("parseSCIMBool(123) should return false")
	}
	if v, ok := parseSCIMBool("TRUE"); !ok || !v {
		t.Fatalf("parseSCIMBool(TRUE) = (%v, %v)", v, ok)
	}
}
