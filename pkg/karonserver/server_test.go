package karonserver_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/pkg/karonmodel"
	"github.com/karon-sh/karon/pkg/karonserver"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPublicEmbeddableContractSurface(t *testing.T) {
	// 1. OpenStore + NewCVEEnricher + NewRemediationAdvisor + NewAuthManager + NewAlertNotifier + NewServerWithOptions
	store, err := karonserver.OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	enricher := karonserver.NewCVEEnricher(store)
	if enricher == nil {
		t.Fatal("NewCVEEnricher returned nil")
	}
	advisor := karonserver.NewRemediationAdvisor(karonserver.LLMConfig{})
	if advisor == nil || advisor.Enabled() {
		t.Fatalf("unexpected default RemediationAdvisor: %+v", advisor)
	}
	authMgr := karonserver.NewAuthManager(karonserver.GoogleAuthConfig{})
	if authMgr == nil || authMgr.Enabled() {
		t.Fatalf("unexpected default AuthManager: %+v", authMgr)
	}
	notifier := karonserver.NewAlertNotifier("https://hooks.example.test/karon")
	if notifier == nil {
		t.Fatal("NewAlertNotifier returned nil")
	}

	// 2. Tenant context helpers & normalization
	if got := karonserver.TenantFromContext(context.Background()); got != karonserver.DefaultTenantID {
		t.Fatalf("expected default tenant, got %q", got)
	}
	if got := karonserver.NormalizeTenantID("  Acme_Prod-01 "); got != "acme_prod-01" {
		t.Fatalf("NormalizeTenantID unexpected: %q", got)
	}
	if got := karonserver.NormalizeTenantID("'; DROP TABLE apps; --"); got != karonserver.DefaultTenantID {
		t.Fatalf("NormalizeTenantID must reject SQLi slug, got %q", got)
	}
	tCtx := karonserver.WithTenant(context.Background(), "Acme-Cloud")
	if got := karonserver.TenantFromContext(tCtx); got != "acme-cloud" {
		t.Fatalf("TenantFromContext(WithTenant) = %q, want acme-cloud", got)
	}

	// 3. SnapshotHostID canonical precedence: MachineID > Hostname > AgentID > ""
	if got := karonserver.SnapshotHostID(nil); got != "" {
		t.Fatalf("SnapshotHostID(nil) = %q", got)
	}
	if got := karonserver.SnapshotHostID(&karonmodel.Snapshot{
		AgentID: "ag-1",
		Host:    karonmodel.HostInfo{Hostname: "host-1", MachineID: "mid-1"},
	}); got != "mid-1" {
		t.Fatalf("SnapshotHostID MachineID precedence failed: %q", got)
	}
	if got := karonserver.SnapshotHostID(&karonmodel.Snapshot{
		AgentID: "ag-1",
		Host:    karonmodel.HostInfo{Hostname: "host-1"},
	}); got != "host-1" {
		t.Fatalf("SnapshotHostID Hostname precedence failed: %q", got)
	}
	if got := karonserver.SnapshotHostID(&karonmodel.Snapshot{AgentID: "ag-1"}); got != "ag-1" {
		t.Fatalf("SnapshotHostID AgentID fallback failed: %q", got)
	}

	// 4. GeneratePostgresRLSDDL
	ddl := karonserver.GeneratePostgresRLSDDL()
	if len(ddl) == 0 {
		t.Fatal("GeneratePostgresRLSDDL returned empty slice")
	}
	joinedDDL := strings.Join(ddl, "\n")
	if !strings.Contains(joinedDDL, "ENABLE ROW LEVEL SECURITY") || !strings.Contains(joinedDDL, "FORCE ROW LEVEL SECURITY") {
		t.Fatalf("GeneratePostgresRLSDDL missing RLS clauses: %s", joinedDDL)
	}

	// 5. SignRollupHMAC / VerifyRollupHMAC
	payload := []byte(`{"enclave_id":"eu-west","apps_count":3}`)
	sig := karonserver.SignRollupHMAC("top-secret-key", payload)
	if !karonserver.VerifyRollupHMAC("top-secret-key", sig, payload) {
		t.Fatalf("VerifyRollupHMAC failed for valid signature %q", sig)
	}
	if karonserver.VerifyRollupHMAC("wrong-key", sig, payload) {
		t.Fatal("VerifyRollupHMAC accepted wrong secret")
	}
	if karonserver.VerifyRollupHMAC("top-secret-key", sig, []byte(`tampered`)) {
		t.Fatal("VerifyRollupHMAC accepted tampered payload")
	}

	// 6. GenerateSelfSignedEnrollmentCA & LoadOrCreateEnrollmentCA + VerifiedClientCertTenant
	ca, keyPEM, err := karonserver.GenerateSelfSignedEnrollmentCA("Karon Public Test CA")
	if err != nil || ca == nil || len(keyPEM) == 0 {
		t.Fatalf("GenerateSelfSignedEnrollmentCA failed: ca=%v len(key)=%d err=%v", ca, len(keyPEM), err)
	}
	caDir := t.TempDir()
	diskCA, err := karonserver.LoadOrCreateEnrollmentCA(filepath.Join(caDir, "ca.crt"), filepath.Join(caDir, "ca.key"))
	if err != nil || diskCA == nil {
		t.Fatalf("LoadOrCreateEnrollmentCA failed: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "agent:pub-host-01"},
	}, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	certPEM, _, _, err := ca.SignAgentCSRForTenant(csrPEM, "agent:pub-host-01", "acme-cloud", 24*time.Hour)
	if err != nil {
		t.Fatalf("SignAgentCSRForTenant: %v", err)
	}
	blk, _ := pem.Decode(certPEM)
	leafCert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	tlsReq := httptest.NewRequest(http.MethodPost, "/api/v1/snapshots", nil)
	tlsReq.TLS = &tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{{leafCert, ca.Cert}},
	}
	if certTenant, ok := karonserver.VerifiedClientCertTenant(tlsReq); !ok || certTenant != "acme-cloud" {
		t.Fatalf("VerifiedClientCertTenant = (%q, %v), want (acme-cloud, true)", certTenant, ok)
	}

	// 7. RefreshEOLCatalogFromAPI against mocked offline HTTP RoundTripper
	eolClient := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`[{"cycle":"22","eol":"2027-04-30","lts":true,"latest":"22.14.0"}]`)),
			}, nil
		}),
	}
	refreshed, err := karonserver.RefreshEOLCatalogFromAPI(context.Background(), "https://eol.example.test/api", []string{"nodejs"}, eolClient)
	if err != nil || refreshed != 1 {
		t.Fatalf("RefreshEOLCatalogFromAPI = (%d, %v), want (1, nil)", refreshed, err)
	}

	// 8. End-to-end NewServerWithOptions embeddable ingest & read with multi-tenant resolver
	srv := karonserver.NewServerWithOptions(store, enricher, karonserver.ServerOptions{
		Advisor:      advisor,
		Auth:         authMgr,
		Notifier:     notifier,
		EnrollmentCA: ca,
		TenantResolver: func(r *http.Request) string {
			return r.Header.Get("X-Tenant")
		},
	})
	defer srv.Close()

	snap := &karonmodel.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "pub-agent-1",
		CollectedAt:   time.Now().UTC(),
		App:           karonmodel.AppMeta{Name: "billing", Environment: "prod", Team: "finops"},
		Host:          karonmodel.HostInfo{Hostname: "pub-host-01", MachineID: "pub-mid-01", OS: "linux", Platform: "vm"},
		Processes:     []karonmodel.ProcessInfo{{PID: 42, Name: "node", Runtime: "nodejs", RuntimeVersion: "22.14.0"}},
	}
	body, _ := json.Marshal(snap)
	ingReq := httptest.NewRequest(http.MethodPost, "/api/v1/snapshots", bytes.NewReader(body))
	ingReq.Header.Set("Content-Type", "application/json")
	ingReq.Header.Set("X-Tenant", "acme-cloud")
	ingRec := httptest.NewRecorder()
	srv.ServeHTTP(ingRec, ingReq)
	if ingRec.Code != http.StatusAccepted {
		t.Fatalf("POST /api/v1/snapshots returned %d: %s", ingRec.Code, ingRec.Body.String())
	}

	readReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	readReq.Header.Set("X-Tenant", "acme-cloud")
	readRec := httptest.NewRecorder()
	srv.ServeHTTP(readRec, readReq)
	if readRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/overview returned %d: %s", readRec.Code, readRec.Body.String())
	}
	var ov karonserver.OverviewResponse
	if err := json.Unmarshal(readRec.Body.Bytes(), &ov); err != nil {
		t.Fatalf("unmarshal overview: %v", err)
	}
	if ov.TotalApps != 1 || ov.TotalHosts != 1 || ov.TotalProcesses != 1 {
		t.Fatalf("unexpected overview for acme-cloud: %+v", ov)
	}

	// Default tenant must see zero apps from acme-cloud
	defRec := httptest.NewRecorder()
	srv.ServeHTTP(defRec, httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil))
	var defOv karonserver.OverviewResponse
	_ = json.Unmarshal(defRec.Body.Bytes(), &defOv)
	if defOv.TotalApps != 0 {
		t.Fatalf("expected 0 apps in default tenant, got %+v", defOv)
	}
}
