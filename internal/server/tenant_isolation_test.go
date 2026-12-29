package server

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
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func TestFullMultiTenantEndToEndIsolation(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(filepath.Join(t.TempDir(), "mt_isolation.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	ca, _, err := GenerateSelfSignedEnrollmentCA("Karon Cloud Test CA")
	if err != nil {
		t.Fatalf("GenerateSelfSignedEnrollmentCA: %v", err)
	}

	// Shared CVE in global catalog affecting both tenants' identical package PURL
	purlLog4j := "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
	if err := store.UpsertVulnerability(context.Background(), model.VulnerabilityRecord{
		ID:               "CVE-2021-44228",
		Severity:         "CRITICAL",
		CVSSScore:        10.0,
		Summary:          "Log4Shell RCE",
		PURL:             purlLog4j,
		Ecosystem:        "Maven",
		PackageName:      "log4j-core",
		InstalledVersion: "2.14.1",
		FixedVersion:     "2.17.1",
		IsKEV:            true,
	}); err != nil {
		t.Fatalf("UpsertVulnerability: %v", err)
	}

	// Map per-tenant ingest keys and session headers via the SaaS control plane hooks
	ingestKeys := map[string]string{
		"Bearer krn_live_acme":   "acme-retail",
		"Bearer krn_live_globex": "globex-bank",
	}
	readTokens := map[string]struct {
		tenant string
		email  string
		role   string
	}{
		"Bearer usr_acme":   {"acme-retail", "alice@acme.io", "admin"},
		"Bearer usr_globex": {"globex-bank", "bob@globex.io", "admin"},
	}

	maxHostsByTenant := map[string]int{
		"acme-retail": 1,
		"globex-bank": 5,
	}

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		EnrollmentCA: ca,
		IngestAuthenticator: func(r *http.Request) (string, string, bool, string) {
			if tid, ok := ingestKeys[r.Header.Get("Authorization")]; ok {
				return tid, "key:" + tid, true, ""
			}
			return "", "", false, "invalid tenant ingest key"
		},
		ReadAuthenticator: func(r *http.Request) (string, *SessionUser, *AccessContext, bool, string) {
			if tok, ok := readTokens[r.Header.Get("Authorization")]; ok {
				return tok.tenant,
					&SessionUser{Email: tok.email, Name: tok.email},
					&AccessContext{Role: tok.role, CanAdmin: true, CanWriteVEX: true, RBACEnabled: true},
					true, ""
			}
			return "", nil, nil, false, "unauthorized workspace session"
		},
		QuotaChecker: func(ctx context.Context, tenantID string, snap *model.Snapshot) error {
			limit := maxHostsByTenant[tenantID]
			if limit <= 0 {
				return nil
			}
			hid := SnapshotHostID(snap)
			exists, err := store.HostExistsForTenant(ctx, hid)
			if err != nil {
				return err
			}
			if exists {
				return nil
			}
			cur, err := store.CountTenantHosts(ctx)
			if err != nil {
				return err
			}
			if cur >= limit {
				return errors.New("host plan quota exceeded; upgrade workspace plan")
			}
			return nil
		},
	})

	// 1. Both tenants ingest an IDENTICAL app name ("payments-api", env="prod"),
	//    IDENTICAL host ID ("web-01"), and IDENTICAL agent ID ("agent-01"),
	//    but with DIFFERENT teams, runtimes, certs, posture findings, and edges!
	ingestFor := func(authHeader string, team, runtimeVer, cn, findingTitle, dbHost string, extraComp bool) int {
		comps := []model.CycloneDXComponent{
			{
				Type: "library", Name: "log4j-core", Version: "2.14.1", PURL: purlLog4j,
				Licenses:   model.MakeLicenseChoices("AGPL-3.0-only"),
				Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "Maven"}, {Name: "karon:source_dir", Value: "/srv/payments"}},
			},
		}
		if extraComp {
			comps = append(comps, model.CycloneDXComponent{
				Type: "library", Name: "commons-text", Version: "1.10.0", PURL: "pkg:maven/org.apache.commons/commons-text@1.10.0",
				Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "Maven"}, {Name: "karon:source_dir", Value: "/srv/payments"}},
			})
		}
		snap := &model.Snapshot{
			SchemaVersion: "1.0",
			AgentID:       "agent-01",
			CollectedAt:   time.Now().UTC(),
			App:           model.AppMeta{Name: "payments-api", Environment: "prod", Team: team, Owner: team + "@corp"},
			Host:          model.HostInfo{Hostname: "web-01", MachineID: "web-01", OS: "linux", OSName: "Ubuntu", OSVersion: "22.04", Platform: "vm"},
			Processes: []model.ProcessInfo{
				{
					PID: 100, Name: "java", Runtime: "java", RuntimeVersion: runtimeVer,
					ServedDir: "/srv/payments", Exposure: "internet", ListeningPorts: []uint32{8443},
					OutboundConns: []model.OutboundConnection{{RemoteHost: dbHost, RemotePort: 5432, Protocol: "postgres"}},
				},
			},
			SBOM: model.CycloneDXBOM{BOMFormat: "CycloneDX", SpecVersion: "1.5", Components: comps},
			TLSCerts: []model.TLSCertInfo{
				{Port: 8443, SubjectCN: cn, Issuer: "Corp CA", Status: "expiring_soon", DaysUntilExpiry: 10, ServedDir: "/srv/payments"},
			},
			SecurityFindings: []model.SecurityFinding{
				{CheckID: "running-as-root", Severity: "CRITICAL", Title: findingTitle, ServedDir: "/srv/payments"},
			},
		}
		raw, _ := json.Marshal(snap)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/snapshots", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", authHeader)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := ingestFor("Bearer krn_live_acme", "acme-checkout", "17.0.9", "pay.acme.io", "Acme Root Finding", "acme-pg.internal", false); code != http.StatusAccepted {
		t.Fatalf("acme ingest failed: HTTP %d", code)
	}
	// Second ingest on same host web-01 with extra component triggers SBOM diff + drift event AND must pass host quota (existing host)
	if code := ingestFor("Bearer krn_live_acme", "acme-checkout", "17.0.10", "pay.acme.io", "Acme Root Finding", "acme-pg.internal", true); code != http.StatusAccepted {
		t.Fatalf("acme second ingest on existing host failed: HTTP %d", code)
	}
	// New host web-02 for acme must hit HTTP 402 Quota Exceeded (limit=1)
	overQuotaSnap := &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "agent-02",
		App:           model.AppMeta{Name: "extra-svc", Environment: "prod"},
		Host:          model.HostInfo{Hostname: "web-02", MachineID: "web-02", OS: "linux"},
	}
	rawOver, _ := json.Marshal(overQuotaSnap)
	reqOver := httptest.NewRequest(http.MethodPost, "/api/v1/snapshots", bytes.NewReader(rawOver))
	reqOver.Header.Set("Authorization", "Bearer krn_live_acme")
	recOver := httptest.NewRecorder()
	srv.ServeHTTP(recOver, reqOver)
	if recOver.Code != http.StatusPaymentRequired {
		t.Fatalf("expected 402 Payment Required on acme host quota overflow, got %d: %s", recOver.Code, recOver.Body.String())
	}

	// Globex ingests with identical app ID, host ID, and agent ID!
	if code := ingestFor("Bearer krn_live_globex", "globex-ledger", "21.0.2", "pay.globex.io", "Globex Root Finding", "globex-pg.internal", false); code != http.StatusAccepted {
		t.Fatalf("globex ingest failed: HTTP %d", code)
	}

	// 2. Unauthenticated read must fail 401
	unauthRec := httptest.NewRecorder()
	srv.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/api/v1/apps", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated read, got %d", unauthRec.Code)
	}

	// 3. Verify strict isolation across EVERY read API for Acme vs Globex
	getJSON := func(auth, path string) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", auth)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s (%s) returned %d: %s", path, auth, rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}

	// Apps, Hosts, Overview, Certs, Posture, Topology, Changes, SBOM Diff, Agents, Scorecards, Licenses, Search
	acmeApps := getJSON("Bearer usr_acme", "/api/v1/apps")
	globexApps := getJSON("Bearer usr_globex", "/api/v1/apps")
	if !strings.Contains(acmeApps, "acme-checkout") || strings.Contains(acmeApps, "globex-ledger") {
		t.Fatalf("acme /apps leaked or missed data: %s", acmeApps)
	}
	if !strings.Contains(globexApps, "globex-ledger") || strings.Contains(globexApps, "acme-checkout") {
		t.Fatalf("globex /apps leaked or missed data: %s", globexApps)
	}

	acmeCerts := getJSON("Bearer usr_acme", "/api/v1/certificates")
	if !strings.Contains(acmeCerts, "pay.acme.io") || strings.Contains(acmeCerts, "pay.globex.io") {
		t.Fatalf("acme /certificates leaked: %s", acmeCerts)
	}
	globexPosture := getJSON("Bearer usr_globex", "/api/v1/posture")
	if !strings.Contains(globexPosture, "Globex Root Finding") || strings.Contains(globexPosture, "Acme Root Finding") {
		t.Fatalf("globex /posture leaked: %s", globexPosture)
	}
	acmeTopo := getJSON("Bearer usr_acme", "/api/v1/topology")
	if !strings.Contains(acmeTopo, "acme-pg.internal") || strings.Contains(acmeTopo, "globex-pg.internal") {
		t.Fatalf("acme /topology leaked: %s", acmeTopo)
	}
	globexChanges := getJSON("Bearer usr_globex", "/api/v1/changes")
	if strings.Contains(globexChanges, "17.0.10") || strings.Contains(globexChanges, "commons-text") {
		t.Fatalf("globex /changes leaked acme drift: %s", globexChanges)
	}
	acmeDiff := getJSON("Bearer usr_acme", "/api/v1/apps/payments-api::prod/sbom-diff")
	if !strings.Contains(acmeDiff, `"has_previous":true`) || !strings.Contains(acmeDiff, "commons-text") {
		t.Fatalf("acme /sbom-diff missing expected diff: %s", acmeDiff)
	}
	globexDiff := getJSON("Bearer usr_globex", "/api/v1/apps/payments-api::prod/sbom-diff")
	if strings.Contains(globexDiff, "commons-text") {
		t.Fatalf("globex /sbom-diff leaked acme snapshot: %s", globexDiff)
	}

	// 4. VEX isolation: Acme marks CVE-2021-44228 not_affected on payments-api::prod; Globex must STILL see it unsuppressed!
	vexReq := httptest.NewRequest(http.MethodPost, "/api/v1/vex", strings.NewReader(`{"cve_id":"CVE-2021-44228","app_id":"payments-api::prod","status":"not_affected","justification":"component_not_present"}`))
	vexReq.Header.Set("Authorization", "Bearer usr_acme")
	vexRec := httptest.NewRecorder()
	srv.ServeHTTP(vexRec, vexReq)
	if vexRec.Code != http.StatusOK && vexRec.Code != http.StatusCreated {
		t.Fatalf("acme VEX upsert failed (%d): %s", vexRec.Code, vexRec.Body.String())
	}
	acmeVulns := getJSON("Bearer usr_acme", "/api/v1/vulnerabilities")
	globexVulns := getJSON("Bearer usr_globex", "/api/v1/vulnerabilities")
	if !strings.Contains(acmeVulns, `"is_suppressed":true`) {
		t.Fatalf("expected acme CVE to be suppressed by VEX: %s", acmeVulns)
	}
	if strings.Contains(globexVulns, `"is_suppressed":true`) || strings.Contains(globexVulns, "acme-checkout") {
		t.Fatalf("globex CVE must NOT be suppressed by acme VEX or leak acme team: %s", globexVulns)
	}

	// 5. Audit log isolation: Acme must not see Globex's ingest events
	acmeAudit := getJSON("Bearer usr_acme", "/api/v1/audit")
	if strings.Contains(acmeAudit, "globex-bank") {
		t.Fatalf("acme /audit leaked globex events: %s", acmeAudit)
	}

	// 6. Tenant-bound mTLS enrollment: token minted in acme-retail must produce a cert with OU="tenant:acme-retail"
	tokReq := httptest.NewRequest(http.MethodPost, "/api/v1/enrollment/tokens", strings.NewReader(`{"label":"acme-prod","app_name":"payments-api","max_uses":1}`))
	tokReq.Header.Set("Authorization", "Bearer usr_acme")
	tokRec := httptest.NewRecorder()
	srv.ServeHTTP(tokRec, tokReq)
	if tokRec.Code != http.StatusCreated {
		t.Fatalf("create enrollment token failed (%d): %s", tokRec.Code, tokRec.Body.String())
	}
	var tokResp EnrollmentTokenResponse
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokResp)

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "agent:web-01"}}, key)
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	enrollBody, _ := json.Marshal(AgentEnrollRequest{Token: tokResp.Token, Hostname: "web-01", CSRPEM: string(csrPEM)})
	enrollRec := httptest.NewRecorder()
	srv.ServeHTTP(enrollRec, httptest.NewRequest(http.MethodPost, "/api/v1/enrollment/enroll", bytes.NewReader(enrollBody)))
	if enrollRec.Code != http.StatusOK {
		t.Fatalf("enroll failed (%d): %s", enrollRec.Code, enrollRec.Body.String())
	}
	var enrollResp AgentEnrollResponse
	_ = json.Unmarshal(enrollRec.Body.Bytes(), &enrollResp)
	blk, _ := pem.Decode([]byte(enrollResp.ClientCertPEM))
	if blk == nil {
		t.Fatalf("invalid client cert PEM")
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatalf("parse client cert: %v", err)
	}
	foundOU := false
	for _, ou := range leaf.Subject.OrganizationalUnit {
		if ou == "tenant:acme-retail" {
			foundOU = true
		}
	}
	if !foundOU {
		t.Fatalf("expected OU=tenant:acme-retail in enrolled cert, got %v", leaf.Subject.OrganizationalUnit)
	}

	// 7. Pruning Tenant A's stale web-01 must NOT touch Tenant B's active web-01!
	oldTime := time.Now().UTC().Add(-96 * time.Hour).Format(time.RFC3339)
	if _, err := store.exec(context.Background(), `UPDATE hosts SET last_seen_at = ? WHERE tenant_id = ? AND id = ?`, oldTime, "acme-retail", "web-01"); err != nil {
		t.Fatalf("age acme host: %v", err)
	}
	pruned, err := store.PruneStaleData(context.Background(), 72*time.Hour, 2*time.Hour, 168*time.Hour)
	if err != nil {
		t.Fatalf("PruneStaleData: %v", err)
	}
	if pruned.PrunedHosts != 1 || pruned.PrunedApps != 1 {
		t.Fatalf("expected 1 pruned host & 1 pruned app (acme only), got %+v", pruned)
	}
	globexUsage, err := store.GetTenantUsage(WithTenant(context.Background(), "globex-bank"))
	if err != nil || globexUsage.TotalHosts != 1 || globexUsage.TotalApps != 1 || globexUsage.TotalProcesses != 1 {
		t.Fatalf("globex data was corrupted by pruning acme's identical host_id! usage=%+v err=%v", globexUsage, err)
	}
}
