package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func TestEO14412CertClassificationMatrix(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		cert     TLSCertView
		wantTier string
		wantCat  string
	}{
		{
			name:     "DSA public key",
			cert:     TLSCertView{PublicKeyAlgo: "DSA", KeySizeBits: 2048, SignatureAlgo: "SHA256-DSA", TLSVersion: "TLS 1.2"},
			wantTier: eo14412Tier1Immediate,
			wantCat:  eo14412CatDSA,
		},
		{
			name:     "DSA signature with empty pub algo",
			cert:     TLSCertView{SignatureAlgo: "DSAWithSHA256", TLSVersion: "TLS 1.2"},
			wantTier: eo14412Tier1Immediate,
			wantCat:  eo14412CatDSA,
		},
		{
			name:     "SHA-1 and TLS 1.1 weak classic",
			cert:     TLSCertView{PublicKeyAlgo: "RSA", KeySizeBits: 2048, SignatureAlgo: "SHA1-RSA", WeakAlgo: true, TLSVersion: "TLS 1.1"},
			wantTier: eo14412Tier1Immediate,
			wantCat:  eo14412CatWeakClassic,
		},
		{
			name:     "Legacy TLS fallback overrides hybrid PQC",
			cert:     TLSCertView{PublicKeyAlgo: "ECDSA", KeySizeBits: 256, SignatureAlgo: "ECDSA-SHA256", TLSVersion: "TLS 1.3", KeyExchangeGroup: "X25519MLKEM768", HybridPQC: true, LegacyTLSFallback: true, LegacyTLSVersion: "TLS 1.1"},
			wantTier: eo14412Tier1Immediate,
			wantCat:  eo14412CatWeakClassic,
		},
		{
			name:     "ECDSA P-256 accelerated ECC",
			cert:     TLSCertView{PublicKeyAlgo: "ECDSA", KeySizeBits: 256, SignatureAlgo: "ECDSA-SHA256", TLSVersion: "TLS 1.3", KeyExchangeGroup: "X25519"},
			wantTier: eo14412Tier2Accelerated,
			wantCat:  eo14412CatAcceleratedECC,
		},
		{
			name:     "Ed25519 accelerated ECC",
			cert:     TLSCertView{PublicKeyAlgo: "Ed25519", KeySizeBits: 256, SignatureAlgo: "PureEd25519", TLSVersion: "TLS 1.3"},
			wantTier: eo14412Tier2Accelerated,
			wantCat:  eo14412CatAcceleratedECC,
		},
		{
			name:     "RSA-2048 with X25519 KEX without hybrid PQC",
			cert:     TLSCertView{PublicKeyAlgo: "RSA", KeySizeBits: 2048, SignatureAlgo: "SHA256-RSA", TLSVersion: "TLS 1.3", KeyExchangeGroup: "X25519"},
			wantTier: eo14412Tier2Accelerated,
			wantCat:  eo14412CatAcceleratedECC,
		},
		{
			name:     "ECDSA P-384 interim bridge",
			cert:     TLSCertView{PublicKeyAlgo: "ECDSA", KeySizeBits: 384, SignatureAlgo: "ECDSA-SHA384", TLSVersion: "TLS 1.3", KeyExchangeGroup: "P-384"},
			wantTier: eo14412TierInterimBridge,
			wantCat:  eo14412CatInterimBridge,
		},
		{
			name:     "RSA-2048 TLS 1.3 interim bridge",
			cert:     TLSCertView{PublicKeyAlgo: "RSA", KeySizeBits: 2048, SignatureAlgo: "SHA256-RSA", TLSVersion: "TLS 1.3"},
			wantTier: eo14412TierInterimBridge,
			wantCat:  eo14412CatInterimBridge,
		},
		{
			name:     "Hybrid PQC X25519MLKEM768",
			cert:     TLSCertView{PublicKeyAlgo: "ECDSA", KeySizeBits: 256, SignatureAlgo: "ECDSA-SHA256", TLSVersion: "TLS 1.3", KeyExchangeGroup: "X25519MLKEM768", HybridPQC: true},
			wantTier: eo14412TierPQCReady,
			wantCat:  eo14412CatPQCReady,
		},
		{
			name:     "ML-DSA-65 PQC ready not misclassified as DSA",
			cert:     TLSCertView{PublicKeyAlgo: "ML-DSA-65", KeySizeBits: 768, SignatureAlgo: "ML-DSA-65", TLSVersion: "TLS 1.3"},
			wantTier: eo14412TierPQCReady,
			wantCat:  eo14412CatPQCReady,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			tier, cat, guidance := classifyEO14412Cert(tc.cert)
			if tier != tc.wantTier || cat != tc.wantCat {
				t.Fatalf("classifyEO14412Cert(%s) = (%q, %q), want (%q, %q)", tc.name, tier, cat, tc.wantTier, tc.wantCat)
			}
			if guidance == "" {
				t.Fatalf("expected non-empty guidance for %s", tc.name)
			}
		})
	}
}

func TestEO14412ECPairingAndCryptoLibClassification(t *testing.T) {
	t.Parallel()
	pairingLibs := []struct {
		name string
		purl string
	}{
		{"blst", "pkg:cargo/blst@0.3.13"},
		{"blsttc", "pkg:cargo/blsttc@8.0.1"},
		{"py_ecc", "pkg:pypi/py-ecc@7.0.1"},
		{"github.com/consensys/gnark-crypto", "pkg:golang/github.com/consensys/gnark-crypto@v0.14.0"},
		{"ark-bls12-381", "pkg:cargo/ark-bls12-381@0.4.0"},
		{"ark-bn254", "pkg:cargo/ark-bn254@0.4.0"},
		{"ark-ec", "pkg:cargo/ark-ec@0.4.2"},
		{"ark-pairing", "pkg:cargo/ark-pairing@0.3.0"},
		{"github.com/kilic/bls12-381", "pkg:golang/github.com/kilic/bls12-381@v0.1.0"},
		{"github.com/cloudflare/bn256", "pkg:golang/github.com/cloudflare/bn256@v0.0.0"},
		{"golang.org/x/crypto/bn256", "pkg:golang/golang.org/x/crypto/bn256@v0.0.0"},
		{"zkcrypto/bls12_381", "pkg:cargo/bls12_381@0.8.0"},
		{"herumi/bls", "pkg:generic/herumi/bls@1.22"},
		{"mcl", "pkg:generic/mcl@1.93"},
		{"pbc", "pkg:deb/debian/pbc@0.5.14"},
		{"relic", "pkg:generic/relic@0.6.0"},
		{"miracl-core", "pkg:pypi/miracl-core@1.0.0"},
		{"pairing", "pkg:cargo/pairing@0.23.0"},
	}

	for _, tc := range pairingLibs {
		fam, ok := matchServerCryptoLibrary(tc.name, tc.purl)
		if !ok || fam != "ec-pairing" {
			t.Fatalf("matchServerCryptoLibrary(%q, %q) = (%q, %v), want (\"ec-pairing\", true)", tc.name, tc.purl, fam, ok)
		}
		qs := classifyServerCryptoLibQuantumStatus(fam, "1.0.0")
		if qs != "weak_classic" {
			t.Fatalf("pairing lib %q QuantumStatus = %q, want weak_classic", tc.name, qs)
		}
		tier, cat, _ := classifyEO14412Library(CBOMCryptoLibrary{Name: tc.name, Family: fam, QuantumStatus: qs})
		if tier != eo14412Tier1Immediate || cat != eo14412CatECPairing {
			t.Fatalf("classifyEO14412Library(%q) = (%q, %q), want (tier1_immediate, ec_pairing)", tc.name, tier, cat)
		}
	}

	// Ensure unrelated package names do not false-positive on exact pairing matchers.
	for _, benign := range []string{"repairing-tool", "public-api", "mclaren-telemetry", "relict-cache", "amcl-unrelated-wrapper"} {
		if fam, ok := matchServerCryptoLibrary(benign, "pkg:npm/"+benign+"@1.0.0"); ok {
			t.Fatalf("benign package %q unexpectedly matched crypto family %q", benign, fam)
		}
	}

	// Tier 2 accelerated ECC libraries vs interim vs PQC-ready.
	for _, accel := range []struct {
		name string
		purl string
	}{
		{"libsodium", "pkg:deb/ubuntu/libsodium@1.0.18"},
		{"tweetnacl", "pkg:npm/tweetnacl@1.0.3"},
		{"curve25519-dalek", "pkg:cargo/curve25519-dalek@4.1.3"},
		{"secp256k1", "pkg:cargo/secp256k1@0.29.0"},
		{"@noble/curves", "pkg:npm/%40noble%2fcurves@1.6.0"},
		{"ed25519", "pkg:cargo/ed25519@2.2.3"},
	} {
		fam, ok := matchServerCryptoLibrary(accel.name, accel.purl)
		if !ok {
			t.Fatalf("expected %q to match crypto library", accel.name)
		}
		qs := classifyServerCryptoLibQuantumStatus(fam, "1.0.0")
		tier, cat, _ := classifyEO14412Library(CBOMCryptoLibrary{Name: accel.name, Family: fam, QuantumStatus: qs})
		if tier != eo14412Tier2Accelerated || cat != eo14412CatAcceleratedECC {
			t.Fatalf("classifyEO14412Library(%q) = (%q, %q), want (tier2_accelerated, accelerated_ecc)", accel.name, tier, cat)
		}
	}

	// Interim bridge and PQC-ready libraries.
	if tier, cat, _ := classifyEO14412Library(CBOMCryptoLibrary{Name: "openssl", Family: "openssl", Version: "3.3.2", QuantumStatus: "quantum_vulnerable"}); tier != eo14412TierInterimBridge || cat != eo14412CatInterimBridge {
		t.Fatalf("openssl 3.3.2 = (%q, %q), want interim_bridge", tier, cat)
	}
	if tier, cat, _ := classifyEO14412Library(CBOMCryptoLibrary{Name: "liboqs-python", Family: "liboqs", Version: "0.12.0", QuantumStatus: "quantum_safe"}); tier != eo14412TierPQCReady || cat != eo14412CatPQCReady {
		t.Fatalf("liboqs = (%q, %q), want pqc_ready", tier, cat)
	}
}

func TestEO14412CBOMIntegrationAndNISTPriorityOrdering(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	now := time.Now().UTC()

	// 1. Internet-exposed Tier 1 (DSA cert + SSH DSA + high OTel RPS 500)
	_, err = store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-t1-ext-high", CollectedAt: now,
		App:  model.AppMeta{Name: "edge-high-rps", Environment: "prod", Team: "sec-ops", Criticality: "tier-2", Tags: map[string]string{"internet-facing": "true"}},
		Host: model.HostInfo{Hostname: "edge-high-01", MachineID: "m-edge-high", OS: "linux", Arch: "amd64", Platform: "kubernetes"},
		Processes: []model.ProcessInfo{
			{PID: 10, Name: "nginx", Runtime: "nginx", Exposure: "internet", ServedDir: "/srv/edge-high"},
		},
		TLSCerts: []model.TLSCertInfo{
			{
				Port: 443, Source: "loopback-tls", SubjectCN: "dsa-high.example.org", Issuer: "Legacy CA",
				NotBefore: now.AddDate(0, -1, 0).Format(time.RFC3339), NotAfter: now.AddDate(0, 6, 0).Format(time.RFC3339),
				DaysUntilExpiry: 180, SignatureAlgo: "SHA256-DSA", Status: "valid",
				PublicKeyAlgo: "DSA", KeySizeBits: 2048, TLSVersion: "TLS 1.2", ServedDir: "/srv/edge-high",
			},
		},
		SecurityFindings: []model.SecurityFinding{
			{CheckID: "eo14412-ssh-dsa", Severity: "CRITICAL", Title: "SSH DSA host key enabled", Detail: "ssh-dss in sshd_config", Remediation: "Disable ssh-dss", ProcessName: "sshd", ServedDir: "/etc/ssh"},
			{CheckID: "eo14412-tls-weak-dh", Severity: "CRITICAL", Title: "TLS weak DH params", Detail: "1024-bit dhparam", Remediation: "Regenerate 2048+ DH", ProcessName: "nginx", ServedDir: "/etc/nginx"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 2. Internet-exposed Tier 1 (DSA cert + lower OTel RPS 20)
	_, err = store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-t1-ext-low", CollectedAt: now,
		App:  model.AppMeta{Name: "edge-low-rps", Environment: "prod", Team: "sec-ops", Criticality: "tier-2", Tags: map[string]string{"internet-facing": "true"}},
		Host: model.HostInfo{Hostname: "edge-low-01", MachineID: "m-edge-low", OS: "linux", Arch: "amd64", Platform: "kubernetes"},
		Processes: []model.ProcessInfo{
			{PID: 11, Name: "nginx", Runtime: "nginx", Exposure: "internet", ServedDir: "/srv/edge-low"},
		},
		TLSCerts: []model.TLSCertInfo{
			{
				Port: 443, Source: "loopback-tls", SubjectCN: "dsa-low.example.org", Issuer: "Legacy CA",
				NotBefore: now.AddDate(0, -1, 0).Format(time.RFC3339), NotAfter: now.AddDate(0, 6, 0).Format(time.RFC3339),
				DaysUntilExpiry: 180, SignatureAlgo: "SHA256-DSA", Status: "valid",
				PublicKeyAlgo: "DSA", KeySizeBits: 2048, TLSVersion: "TLS 1.2", ServedDir: "/srv/edge-low",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 3. Internal-only Tier 1 (IKE DH 24 + pairing library)
	_, err = store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-t1-int", CollectedAt: now,
		App:  model.AppMeta{Name: "internal-t1-svc", Environment: "prod", Team: "sec-ops", Criticality: "tier-2"},
		Host: model.HostInfo{Hostname: "int-t1-01", MachineID: "m-int-t1", OS: "linux", Arch: "amd64", Platform: "vmware"},
		Processes: []model.ProcessInfo{
			{PID: 12, Name: "charon", Runtime: "go", Exposure: "loopback", ServedDir: "/srv/internal-t1"},
		},
		SecurityFindings: []model.SecurityFinding{
			{CheckID: "eo14412-ike-deprecated-dh", Severity: "CRITICAL", Title: "IKE DH24 configured", Detail: "modp2048s256 in swanctl.conf", Remediation: "Migrate to ecp384/ML-KEM", ProcessName: "charon", ServedDir: "/etc/swanctl"},
			{CheckID: "eo14412-ssh-deprecated-dh", Severity: "CRITICAL", Title: "SSH group14-sha1 configured", Detail: "diffie-hellman-group14-sha1", Remediation: "Use mlkem768x25519-sha256", ProcessName: "sshd", ServedDir: "/etc/ssh"},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.6",
			Components: []model.CycloneDXComponent{
				compLicLoaded("library", "blst", "0.3.13", "pkg:cargo/blst@0.3.13", "Cargo", "/srv/internal-t1", "syft", "Apache-2.0"),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 4. Internet-exposed Tier 2 (ECDSA P-256 cert + SSH/IKE accelerated ECC)
	_, err = store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-t2-ext", CollectedAt: now,
		App:  model.AppMeta{Name: "edge-t2-ecc", Environment: "prod", Team: "sec-ops", Criticality: "tier-2", Tags: map[string]string{"internet-facing": "true"}},
		Host: model.HostInfo{Hostname: "edge-t2-01", MachineID: "m-edge-t2", OS: "linux", Arch: "amd64", Platform: "kubernetes"},
		Processes: []model.ProcessInfo{
			{PID: 13, Name: "envoy", Runtime: "envoy", Exposure: "internet", ServedDir: "/srv/edge-t2"},
		},
		TLSCerts: []model.TLSCertInfo{
			{
				Port: 443, Source: "loopback-tls", SubjectCN: "p256-edge.example.org", Issuer: "Public CA",
				NotBefore: now.AddDate(0, -1, 0).Format(time.RFC3339), NotAfter: now.AddDate(0, 6, 0).Format(time.RFC3339),
				DaysUntilExpiry: 180, SignatureAlgo: "ECDSA-SHA256", Status: "valid",
				PublicKeyAlgo: "ECDSA", KeySizeBits: 256, TLSVersion: "TLS 1.3", ServedDir: "/srv/edge-t2",
			},
		},
		SecurityFindings: []model.SecurityFinding{
			{CheckID: "eo14412-ssh-accelerated-ecc", Severity: "HIGH", Title: "SSH P-256 without hybrid PQC", Detail: "ecdsa-sha2-nistp256", Remediation: "Enable mlkem768x25519-sha256", ProcessName: "sshd", ServedDir: "/etc/ssh"},
			{CheckID: "eo14412-ike-accelerated-ecc", Severity: "HIGH", Title: "IKE ecp256 without hybrid PQC", Detail: "ecp256 in swanctl.conf", Remediation: "Enable ke1_mlkem768", ProcessName: "charon", ServedDir: "/etc/swanctl"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 5. Internal Interim Bridge (ECDSA P-384 cert)
	_, err = store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-interim", CollectedAt: now,
		App:  model.AppMeta{Name: "internal-interim-svc", Environment: "prod", Team: "sec-ops", Criticality: "tier-2"},
		Host: model.HostInfo{Hostname: "int-interim-01", MachineID: "m-int-interim", OS: "linux", Arch: "amd64", Platform: "vmware"},
		Processes: []model.ProcessInfo{
			{PID: 14, Name: "java", Runtime: "java", Exposure: "loopback", ServedDir: "/srv/interim"},
		},
		TLSCerts: []model.TLSCertInfo{
			{
				Port: 8443, Source: "loopback-tls", SubjectCN: "p384.corp.internal", Issuer: "Corp CA",
				NotBefore: now.AddDate(0, -1, 0).Format(time.RFC3339), NotAfter: now.AddDate(0, 6, 0).Format(time.RFC3339),
				DaysUntilExpiry: 180, SignatureAlgo: "ECDSA-SHA384", Status: "valid",
				PublicKeyAlgo: "ECDSA", KeySizeBits: 384, TLSVersion: "TLS 1.3", ServedDir: "/srv/interim",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Seed OTel RPS for edge-high-rps (500 RPS) vs edge-low-rps (20 RPS)
	_, err = store.UpsertOTelServiceMetrics(ctx, []parsedOTelCandidate{
		{metric: OTelServiceMetric{ServiceName: "edge-high-rps", AppID: "edge-high-rps::prod", Environment: "prod", RPS: 500, Source: "otlp"}},
		{metric: OTelServiceMetric{ServiceName: "edge-low-rps", AppID: "edge-low-rps::prod", Environment: "prod", RPS: 20, Source: "otlp"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{})
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/cbom", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/cbom returned %d: %s", rec.Code, rec.Body.String())
	}

	var rep CBOMReport
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal CBOMReport: %v", err)
	}

	if rep.EO14412Summary == nil {
		t.Fatal("expected non-nil eo14412_summary")
	}
	if rep.EO14412Summary.AdvisoryDate != EO14412AdvisoryDate || rep.EO14412Summary.AdvisoryURL != EO14412AdvisoryURL {
		t.Fatalf("unexpected advisory metadata: %+v", rep.EO14412Summary)
	}
	if len(rep.ProtocolFindings) != 6 {
		t.Fatalf("expected all 6 EO 14412 protocol findings, got %d: %+v", len(rep.ProtocolFindings), rep.ProtocolFindings)
	}
	if rep.EO14412Summary.DSACount != 3 { // 2 DSA certs + 1 eo14412-ssh-dsa
		t.Fatalf("DSACount = %d, want 3", rep.EO14412Summary.DSACount)
	}
	if rep.EO14412Summary.DeprecatedDHCount != 3 { // tls-weak-dh + ike-deprecated-dh + ssh-deprecated-dh
		t.Fatalf("DeprecatedDHCount = %d, want 3", rep.EO14412Summary.DeprecatedDHCount)
	}
	if rep.EO14412Summary.ECPairingCount != 1 { // blst
		t.Fatalf("ECPairingCount = %d, want 1", rep.EO14412Summary.ECPairingCount)
	}
	if rep.EO14412Summary.AcceleratedECCCount != 3 { // 1 P-256 cert + 2 protocol findings
		t.Fatalf("AcceleratedECCCount = %d, want 3", rep.EO14412Summary.AcceleratedECCCount)
	}

	// Verify NIST exposure + OTel priority ordering in priority_migrations.
	idxOf := func(substr string) int {
		for i, m := range rep.PriorityMigrations {
			if strings.Contains(m.Target, substr) {
				return i
			}
		}
		return -1
	}

	iHighExtT1 := idxOf("dsa-high.example.org")
	iLowExtT1 := idxOf("dsa-low.example.org")
	iIntT1 := idxOf("eo14412-ike-deprecated-dh")
	iExtT2 := idxOf("p256-edge.example.org")
	iInterim := idxOf("p384.corp.internal")
	if iHighExtT1 < 0 || iLowExtT1 < 0 || iIntT1 < 0 || iExtT2 < 0 || iInterim < 0 {
		t.Fatalf("missing expected priority_migrations targets: high=%d low=%d intT1=%d extT2=%d interim=%d",
			iHighExtT1, iLowExtT1, iIntT1, iExtT2, iInterim)
	}
	if !(iHighExtT1 < iLowExtT1 && iLowExtT1 < iIntT1 && iIntT1 < iExtT2 && iExtT2 < iInterim) {
		t.Fatalf("NIST EO 14412 priority order violated: highExtT1=%d lowExtT1=%d intT1=%d extT2=%d interim=%d\nmigrations=%+v",
			iHighExtT1, iLowExtT1, iIntT1, iExtT2, iInterim, rep.PriorityMigrations)
	}
	if rep.PriorityMigrations[iHighExtT1].OTelRPS != 500 {
		t.Fatalf("expected OTelRPS=500 on edge-high-rps migration, got %v", rep.PriorityMigrations[iHighExtT1].OTelRPS)
	}
	if rep.PriorityMigrations[iIntT1].AssetType != "protocol" {
		t.Fatalf("expected asset_type=protocol on IKE finding, got %q", rep.PriorityMigrations[iIntT1].AssetType)
	}
}

func TestEO14412CompliancePackCustomYAMLAndRBACIsolation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	now := time.Now().UTC()

	// Team A: Failing Tier 1 (DSA + IKE DH22 + gnark-crypto) + internet-exposed Tier 2
	_, err = store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-team-a", CollectedAt: now,
		App:  model.AppMeta{Name: "team-a-gateway", Environment: "prod", Team: "team-a", Criticality: "tier-1", Tags: map[string]string{"internet-facing": "true"}},
		Host: model.HostInfo{Hostname: "team-a-01", MachineID: "m-team-a", OS: "linux", Arch: "amd64", Platform: "kubernetes"},
		Processes: []model.ProcessInfo{
			{PID: 101, Name: "gateway", Runtime: "go", Exposure: "internet", ServedDir: "/srv/team-a"},
		},
		TLSCerts: []model.TLSCertInfo{
			{
				Port: 443, Source: "loopback-tls", SubjectCN: "a-p256.example.org", Issuer: "CA",
				NotBefore: now.AddDate(0, -1, 0).Format(time.RFC3339), NotAfter: now.AddDate(0, 6, 0).Format(time.RFC3339),
				DaysUntilExpiry: 180, SignatureAlgo: "ECDSA-SHA256", Status: "valid",
				PublicKeyAlgo: "ECDSA", KeySizeBits: 256, TLSVersion: "TLS 1.3", ServedDir: "/srv/team-a",
			},
		},
		SecurityFindings: []model.SecurityFinding{
			{CheckID: "eo14412-ssh-dsa", Severity: "CRITICAL", Title: "SSH DSA enabled", Detail: "ssh-dss", Remediation: "Remove ssh-dss", ProcessName: "sshd", ServedDir: "/etc/ssh"},
			{CheckID: "eo14412-ike-deprecated-dh", Severity: "CRITICAL", Title: "IKE DH22 enabled", Detail: "modp1024s160", Remediation: "Remove DH22", ProcessName: "charon", ServedDir: "/etc/swanctl"},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.6",
			Components: []model.CycloneDXComponent{
				compLicLoaded("library", "github.com/consensys/gnark-crypto", "0.14.0", "pkg:golang/github.com/consensys/gnark-crypto@v0.14.0", "Go", "/srv/team-a", "syft", "Apache-2.0"),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Team B: Clean PQC-ready workload (zero Tier 1, zero Tier 2)
	_, err = store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-team-b", CollectedAt: now,
		App:  model.AppMeta{Name: "team-b-pqc", Environment: "prod", Team: "team-b", Criticality: "tier-1"},
		Host: model.HostInfo{Hostname: "team-b-01", MachineID: "m-team-b", OS: "linux", Arch: "amd64", Platform: "kubernetes"},
		Processes: []model.ProcessInfo{
			{PID: 202, Name: "pqc-svc", Runtime: "go", Exposure: "loopback", ServedDir: "/srv/team-b"},
		},
		TLSCerts: []model.TLSCertInfo{
			{
				Port: 443, Source: "loopback-tls", SubjectCN: "b-pqc.internal", Issuer: "PQC CA",
				NotBefore: now.AddDate(0, -1, 0).Format(time.RFC3339), NotAfter: now.AddDate(1, 0, 0).Format(time.RFC3339),
				DaysUntilExpiry: 365, SignatureAlgo: "ML-DSA-65", Status: "valid",
				PublicKeyAlgo: "ML-DSA-65", KeySizeBits: 768, TLSVersion: "TLS 1.3", QuantumStatus: "quantum_safe", ServedDir: "/srv/team-b",
			},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.6",
			Components: []model.CycloneDXComponent{
				compLic("library", "openssl", "3.5.0", "pkg:deb/ubuntu/openssl@3.5.0", "Ubuntu", "/srv/team-b", "syft", "Apache-2.0"),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Team C: Internal-only Tier 2 accelerated ECC (EO14412-4 -> WARN, EO14412-5 -> WARN)
	_, err = store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0", AgentID: "ag-team-c", CollectedAt: now,
		App:  model.AppMeta{Name: "team-c-internal", Environment: "prod", Team: "team-c", Criticality: "tier-2"},
		Host: model.HostInfo{Hostname: "team-c-01", MachineID: "m-team-c", OS: "linux", Arch: "amd64", Platform: "vmware"},
		Processes: []model.ProcessInfo{
			{PID: 303, Name: "api", Runtime: "go", Exposure: "loopback", ServedDir: "/srv/team-c"},
		},
		TLSCerts: []model.TLSCertInfo{
			{
				Port: 8443, Source: "loopback-tls", SubjectCN: "c-p256.internal", Issuer: "Corp CA",
				NotBefore: now.AddDate(0, -1, 0).Format(time.RFC3339), NotAfter: now.AddDate(0, 6, 0).Format(time.RFC3339),
				DaysUntilExpiry: 180, SignatureAlgo: "ECDSA-SHA256", Status: "valid",
				PublicKeyAlgo: "ECDSA", KeySizeBits: 256, TLSVersion: "TLS 1.3", ServedDir: "/srv/team-c",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Custom YAML pack exercising all 5 eo14412_* metric_check keys
	customYAML := `frameworks:
  - id: custom-eo14412
    title: Custom EO 14412 Board Pack
    controls:
      - id: C-DSA
        article: Sec 1
        title: Custom DSA Check
        metric_check: eo14412_dsa_zero
      - id: C-DH
        article: Sec 2
        title: Custom DH Check
        metric_check: eo14412_dh_zero
      - id: C-PAIR
        article: Sec 3
        title: Custom Pairing Check
        metric_check: eo14412_ec_pairing_zero
      - id: C-ECC
        article: Sec 4
        title: Custom ECC Check
        metric_check: eo14412_accelerated_ecc
      - id: C-PQC
        article: Sec 5
        title: Custom PQC Transition Check
        metric_check: eo14412_pqc_transition
`
	compFile := filepath.Join(t.TempDir(), "custom-eo14412.yaml")
	if err := os.WriteFile(compFile, []byte(customYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCompliancePacksStrict(compFile); err != nil {
		t.Fatalf("LoadCompliancePacksStrict rejected eo14412 metric checks: %v", err)
	}

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{ComplianceFile: compFile})

	// 1. Frameworks list includes usg-pqc-eo14412 with control_count=5
	recFws := httptest.NewRecorder()
	srv.ServeHTTP(recFws, httptest.NewRequest(http.MethodGet, "/api/v1/compliance/frameworks", nil))
	var fwResp ComplianceFrameworksResponse
	if err := json.Unmarshal(recFws.Body.Bytes(), &fwResp); err != nil {
		t.Fatal(err)
	}
	foundEO := false
	for _, fw := range fwResp.Frameworks {
		if fw.ID == "usg-pqc-eo14412" && fw.Source == "builtin" && fw.ControlCount == 5 {
			foundEO = true
		}
	}
	if !foundEO {
		t.Fatalf("usg-pqc-eo14412 missing from frameworks list: %+v", fwResp.Frameworks)
	}

	// 2. Admin evaluation of usg-pqc-eo14412 (via alias eo14412): all 5 controls FAIL
	recAdmin := httptest.NewRecorder()
	srv.ServeHTTP(recAdmin, httptest.NewRequest(http.MethodGet, "/api/v1/compliance?framework=eo14412", nil))
	if recAdmin.Code != http.StatusOK {
		t.Fatalf("GET compliance?framework=eo14412 returned %d", recAdmin.Code)
	}
	var adminRep ComplianceReport
	if err := json.Unmarshal(recAdmin.Body.Bytes(), &adminRep); err != nil {
		t.Fatal(err)
	}
	if adminRep.Framework != "usg-pqc-eo14412" || len(adminRep.Controls) != 5 || adminRep.FailedControls != 5 || adminRep.SHA256Digest == "" || !strings.Contains(adminRep.MarkdownReport, "EO14412-1") {
		t.Fatalf("unexpected admin EO 14412 compliance report: %+v", adminRep)
	}

	// 3. Team B scoped compliance & CBOM: all 5 controls PASS, zero Team A leakage
	reqB := httptest.NewRequest(http.MethodGet, "/api/v1/compliance?framework=usg-pqc-eo14412", nil)
	reqB.Header.Set("X-Karon-Demo-Role", "team:team-b")
	recB := httptest.NewRecorder()
	srv.ServeHTTP(recB, reqB)
	var teamBRep ComplianceReport
	if err := json.Unmarshal(recB.Body.Bytes(), &teamBRep); err != nil {
		t.Fatal(err)
	}
	if teamBRep.PassedControls != 5 || teamBRep.FailedControls != 0 || strings.Contains(recB.Body.String(), "team-a-gateway") {
		t.Fatalf("expected team-b to pass all 5 EO 14412 controls with zero leakage, got %+v", teamBRep)
	}

	reqCBOMB := httptest.NewRequest(http.MethodGet, "/api/v1/cbom", nil)
	reqCBOMB.Header.Set("X-Karon-Demo-Role", "team:team-b")
	recCBOMB := httptest.NewRecorder()
	srv.ServeHTTP(recCBOMB, reqCBOMB)
	if strings.Contains(recCBOMB.Body.String(), "team-a-gateway") || strings.Contains(recCBOMB.Body.String(), "gnark-crypto") || strings.Contains(recCBOMB.Body.String(), "eo14412-ssh-dsa") {
		t.Fatalf("RBAC leak in GET /api/v1/cbom for team-b: %s", recCBOMB.Body.String())
	}

	// 4. Team C scoped compliance: EO14412-4 WARN (internal-only Tier 2) and EO14412-5 WARN (no PQC yet, zero internet-exposed urgent)
	reqC := httptest.NewRequest(http.MethodGet, "/api/v1/compliance?framework=usg-pqc-eo14412", nil)
	reqC.Header.Set("X-Karon-Demo-Role", "team:team-c")
	recC := httptest.NewRecorder()
	srv.ServeHTTP(recC, reqC)
	var teamCRep ComplianceReport
	if err := json.Unmarshal(recC.Body.Bytes(), &teamCRep); err != nil {
		t.Fatal(err)
	}
	ctrlByID := map[string]ComplianceControl{}
	for _, c := range teamCRep.Controls {
		ctrlByID[c.ID] = c
	}
	if ctrlByID["EO14412-1"].Status != "PASS" || ctrlByID["EO14412-2"].Status != "PASS" || ctrlByID["EO14412-3"].Status != "PASS" ||
		ctrlByID["EO14412-4"].Status != "WARN" || ctrlByID["EO14412-5"].Status != "WARN" {
		t.Fatalf("unexpected team-c EO 14412 control statuses: %+v", teamCRep.Controls)
	}

	// 5. Custom YAML pack evaluates identically for admin
	recCustom := httptest.NewRecorder()
	srv.ServeHTTP(recCustom, httptest.NewRequest(http.MethodGet, "/api/v1/compliance?framework=custom-eo14412", nil))
	var customRep ComplianceReport
	if err := json.Unmarshal(recCustom.Body.Bytes(), &customRep); err != nil {
		t.Fatal(err)
	}
	if customRep.Source != "custom" || len(customRep.Controls) != 5 || customRep.FailedControls != 5 {
		t.Fatalf("unexpected custom EO 14412 compliance report: %+v", customRep)
	}
}

func TestEO14412MCPEnrichmentAndRBAC(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	if err := SeedDemoData(ctx, store); err != nil {
		t.Fatalf("SeedDemoData: %v", err)
	}
	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{})

	callCBOM := func(roleHeader string) map[string]any {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"karon_get_cbom_summary","arguments":{}}}`))
		if roleHeader != "" {
			req.Header.Set("X-Karon-Demo-Role", roleHeader)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("MCP returned %d: %s", rec.Code, rec.Body.String())
		}
		var env struct {
			Result struct {
				IsError bool `json:"isError"`
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Result.IsError || len(env.Result.Content) == 0 {
			t.Fatalf("unexpected MCP response: %s", rec.Body.String())
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(env.Result.Content[0].Text), &payload); err != nil {
			t.Fatalf("unmarshal MCP tool payload: %v", err)
		}
		return payload
	}

	adminPayload := callCBOM("")
	eoSum, ok := adminPayload["eo14412_summary"].(map[string]any)
	if !ok || eoSum["advisory_date"] != EO14412AdvisoryDate {
		t.Fatalf("expected eo14412_summary in MCP karon_get_cbom_summary, got %+v", adminPayload["eo14412_summary"])
	}
	pfs, ok := adminPayload["protocol_findings"].([]any)
	if !ok || len(pfs) < 2 {
		t.Fatalf("expected >= 2 protocol_findings in MCP karon_get_cbom_summary, got %+v", adminPayload["protocol_findings"])
	}

	// Team-scoped MCP call (ai-platform should NOT see supply-chain or data-science protocol findings)
	scopedPayload := callCBOM("team:ai-platform")
	rawScoped, _ := json.Marshal(scopedPayload)
	if strings.Contains(string(rawScoped), "warehouse-erp-legacy") || strings.Contains(string(rawScoped), "eo14412-ssh-dsa") || strings.Contains(string(rawScoped), "eo14412-ike-deprecated-dh") {
		t.Fatalf("MCP karon_get_cbom_summary leaked cross-team EO 14412 findings: %s", string(rawScoped))
	}
}

func TestEO14412SeedDemoCoverage(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	if err := SeedDemoData(ctx, store); err != nil {
		t.Fatalf("SeedDemoData: %v", err)
	}

	cbom, err := store.GetCBOMReport(ctx, AccessContext{})
	if err != nil {
		t.Fatalf("GetCBOMReport: %v", err)
	}
	if cbom.EO14412Summary == nil {
		t.Fatal("expected eo14412_summary on seeded CBOM report")
	}
	s := cbom.EO14412Summary
	if s.Tier1Immediate == 0 || s.Tier2Accelerated == 0 || s.InterimBridge == 0 || s.PQCReady == 0 || s.InternetExposedUrgent == 0 {
		t.Fatalf("expected all 4 EO 14412 tiers + internet_exposed_urgent populated in demo seed: %+v", s)
	}
	if s.DSACount < 1 || s.DeprecatedDHCount < 1 || s.ECPairingCount < 2 || s.AcceleratedECCCount < 1 {
		t.Fatalf("expected all EO 14412 categories populated in demo seed: %+v", s)
	}

	var sawSSHDSA, sawIKEDH bool
	for _, pf := range cbom.ProtocolFindings {
		if pf.CheckID == "eo14412-ssh-dsa" {
			sawSSHDSA = true
		}
		if pf.CheckID == "eo14412-ike-deprecated-dh" {
			sawIKEDH = true
		}
	}
	if !sawSSHDSA || !sawIKEDH {
		t.Fatalf("expected seeded eo14412-ssh-dsa (%v) and eo14412-ike-deprecated-dh (%v)", sawSSHDSA, sawIKEDH)
	}

	var sawGnark, sawBlst bool
	for _, lib := range cbom.CryptoLibraries {
		if strings.Contains(lib.Name, "gnark-crypto") && lib.LoadedInMemory && lib.EO14412Category == eo14412CatECPairing {
			sawGnark = true
		}
		if lib.Name == "blst" && lib.LoadedInMemory && lib.EO14412Category == eo14412CatECPairing {
			sawBlst = true
		}
	}
	if !sawGnark || !sawBlst {
		t.Fatalf("expected confirmed-loaded gnark-crypto (%v) and blst (%v) pairing libs in demo seed", sawGnark, sawBlst)
	}

	var sawP256Ext, sawP384Interim, sawHybridPQC bool
	for _, c := range cbom.Certificates {
		if c.SubjectCN == "checkout.example.org" && c.EO14412Tier == eo14412Tier2Accelerated && c.InternetExposed {
			sawP256Ext = true
		}
		if c.SubjectCN == "fulfilment.corp.internal" && c.EO14412Tier == eo14412TierInterimBridge {
			sawP384Interim = true
		}
		if c.KeyExchangeGroup == "X25519MLKEM768" && c.EO14412Tier == eo14412TierPQCReady {
			sawHybridPQC = true
		}
	}
	if !sawP256Ext || !sawP384Interim || !sawHybridPQC {
		t.Fatalf("expected seeded P-256 ext (%v), P-384 interim (%v), and hybrid PQC (%v) certs", sawP256Ext, sawP384Interim, sawHybridPQC)
	}

	compRep, err := store.EvaluateCompliance(ctx, "usg-pqc-eo14412")
	if err != nil {
		t.Fatalf("EvaluateCompliance(usg-pqc-eo14412): %v", err)
	}
	if compRep.Framework != "usg-pqc-eo14412" || len(compRep.Controls) != 5 || compRep.SHA256Digest == "" {
		t.Fatalf("unexpected seeded EO 14412 compliance report: %+v", compRep)
	}
}
