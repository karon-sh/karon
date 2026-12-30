package server

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/agent"
	"github.com/karon-sh/karon/internal/model"
)

func TestV230CBOMHybridPQCLegacyFallbackAndChainVerification(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "cbom-tls.db"))
	if err != nil {
		t.Fatalf("OpenStore failed: %v", err)
	}
	defer store.Close()
	admin := AccessContext{Role: "admin", CanAdmin: true}
	ctx := context.Background()
	now := time.Now().UTC()

	certs := []model.TLSCertInfo{
		{
			Port:             443,
			Source:           "loopback-tls",
			SubjectCN:        "pqc-gateway.internal",
			Issuer:           "Karon Test Intermediate CA",
			NotBefore:        now.Add(-24 * time.Hour).Format(time.RFC3339),
			NotAfter:         now.Add(180 * 24 * time.Hour).Format(time.RFC3339),
			DaysUntilExpiry:  180,
			SignatureAlgo:    "ECDSA-SHA256",
			Status:           "valid",
			ProcessName:      "envoy",
			ServedDir:        "/srv/pqc-gateway",
			PublicKeyAlgo:    "ECDSA",
			KeySizeBits:      256,
			TLSVersion:       "TLS 1.3",
			CipherSuite:      "TLS_AES_128_GCM_SHA256",
			QuantumStatus:    "quantum_safe",
			KeyExchangeGroup: "X25519MLKEM768",
			HybridPQC:        true,
			ChainVerified:    true,
			ChainLength:      2,
			HopScope:         "local_listener",
		},
		{
			Port:             8443,
			Source:           "loopback-tls",
			SubjectCN:        "classical-api.internal",
			Issuer:           "Karon Test Intermediate CA",
			NotBefore:        now.Add(-24 * time.Hour).Format(time.RFC3339),
			NotAfter:         now.Add(180 * 24 * time.Hour).Format(time.RFC3339),
			DaysUntilExpiry:  180,
			SignatureAlgo:    "ECDSA-SHA256",
			Status:           "valid",
			ProcessName:      "nginx",
			ServedDir:        "/srv/pqc-gateway",
			PublicKeyAlgo:    "ECDSA",
			KeySizeBits:      256,
			TLSVersion:       "TLS 1.3",
			CipherSuite:      "TLS_AES_256_GCM_SHA384",
			QuantumStatus:    "quantum_vulnerable",
			KeyExchangeGroup: "X25519",
			HybridPQC:        false,
			ChainVerified:    true,
			ChainLength:      2,
			HopScope:         "local_listener",
		},
		{
			Port:              9443,
			Source:            "east-west-tls",
			SubjectCN:         "legacy-fallback.internal",
			Issuer:            "Karon Test Intermediate CA",
			NotBefore:         now.Add(-24 * time.Hour).Format(time.RFC3339),
			NotAfter:          now.Add(180 * 24 * time.Hour).Format(time.RFC3339),
			DaysUntilExpiry:   180,
			SignatureAlgo:     "ECDSA-SHA256",
			Status:            "valid",
			ProcessName:       "payments",
			ServedDir:         "/srv/pqc-gateway",
			PublicKeyAlgo:     "ECDSA",
			KeySizeBits:       256,
			TLSVersion:        "TLS 1.3",
			CipherSuite:       "TLS_AES_128_GCM_SHA256",
			KeyExchangeGroup:  "X25519MLKEM768",
			HybridPQC:         true,
			ChainVerified:     true,
			ChainLength:       2,
			LegacyTLSFallback: true,
			LegacyTLSVersion:  "TLS 1.1",
			HopScope:          "east_west_hop",
		},
		{
			Port:             10250,
			Source:           "loopback-tls",
			SubjectCN:        "kubelet-selfsigned.internal",
			Issuer:           "kubelet-selfsigned.internal",
			NotBefore:        now.Add(-24 * time.Hour).Format(time.RFC3339),
			NotAfter:         now.Add(180 * 24 * time.Hour).Format(time.RFC3339),
			DaysUntilExpiry:  180,
			IsSelfSigned:     true,
			SignatureAlgo:    "ECDSA-SHA256",
			Status:           "valid",
			ProcessName:      "kubelet",
			ServedDir:        "/srv/pqc-gateway",
			PublicKeyAlgo:    "ECDSA",
			KeySizeBits:      256,
			TLSVersion:       "TLS 1.3",
			CipherSuite:      "TLS_AES_128_GCM_SHA256",
			QuantumStatus:    "quantum_safe",
			KeyExchangeGroup: "X25519MLKEM768",
			HybridPQC:        true,
			ChainVerified:    false,
			ChainLength:      1,
			ChainError:       "self_signed",
			HopScope:         "local_listener",
		},
	}

	bom := model.CycloneDXBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
	}
	agent.AppendCBOMComponents(&bom, certs)

	snap := &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "karon-pqc-node-01",
		AgentVersion:  "2.3.0",
		CollectedAt:   now,
		App: model.AppMeta{
			Name:        "pqc-gateway",
			Environment: "prod",
			Team:        "platform-sec",
			Criticality: "tier-1",
		},
		Host: model.HostInfo{
			Hostname:  "pqc-node-01",
			MachineID: "mid-pqc-01",
			OS:        "linux",
			OSName:    "Ubuntu",
			OSVersion: "24.04",
			Arch:      "amd64",
			Platform:  "kubernetes",
		},
		Processes: []model.ProcessInfo{
			{
				PID:        101,
				Name:       "envoy",
				Runtime:    "envoy",
				ServedDir:  "/srv/pqc-gateway",
				Exposure:   "internet",
				ListeningPorts: []uint32{443, 8443, 10250},
			},
		},
		TLSCerts: certs,
		SBOM:     bom,
	}

	if _, err := store.IngestSnapshot(ctx, snap); err != nil {
		t.Fatalf("IngestSnapshot failed: %v", err)
	}

	rep, err := store.GetCBOMReport(ctx, admin)
	if err != nil {
		t.Fatalf("GetCBOMReport failed: %v", err)
	}

	if rep.Summary.TotalCryptoAssets != 4 {
		t.Fatalf("TotalCryptoAssets = %d, want 4", rep.Summary.TotalCryptoAssets)
	}
	if rep.Summary.QuantumSafeCount != 2 {
		t.Errorf("QuantumSafeCount = %d, want 2 (2 hybrid PQC endpoints without legacy fallback)", rep.Summary.QuantumSafeCount)
	}
	if rep.Summary.HybridPQCCount != 2 {
		t.Errorf("HybridPQCCount = %d, want 2", rep.Summary.HybridPQCCount)
	}
	if rep.Summary.QuantumVulnerableCount != 1 {
		t.Errorf("QuantumVulnerableCount = %d, want 1 (classical X25519)", rep.Summary.QuantumVulnerableCount)
	}
	if rep.Summary.WeakClassicCount != 1 {
		t.Errorf("WeakClassicCount = %d, want 1 (TLS 1.1 legacy fallback)", rep.Summary.WeakClassicCount)
	}
	if rep.Summary.LegacyFallbackCount != 1 {
		t.Errorf("LegacyFallbackCount = %d, want 1", rep.Summary.LegacyFallbackCount)
	}
	if rep.Summary.UnverifiedChainCount != 1 {
		t.Errorf("UnverifiedChainCount = %d, want 1 (self_signed)", rep.Summary.UnverifiedChainCount)
	}

	// Verify enriched TLSCertView fields round-tripped cleanly via zero-migration SBOM merge
	certByCN := map[string]TLSCertView{}
	for _, c := range rep.Certificates {
		certByCN[c.SubjectCN] = c
	}
	if pqc := certByCN["pqc-gateway.internal"]; !pqc.HybridPQC || pqc.KeyExchangeGroup != "X25519MLKEM768" || !pqc.ChainVerified || pqc.QuantumStatus != "quantum_safe" {
		t.Errorf("unexpected enriched hybrid PQC cert: %+v", pqc)
	}
	if leg := certByCN["legacy-fallback.internal"]; !leg.LegacyTLSFallback || leg.LegacyTLSVersion != "TLS 1.1" || leg.QuantumStatus != "weak_classic" || leg.HopScope != "east_west_hop" {
		t.Errorf("unexpected enriched legacy fallback cert: %+v", leg)
	}
	if unv := certByCN["kubelet-selfsigned.internal"]; unv.ChainVerified || unv.ChainError != "self_signed" {
		t.Errorf("unexpected enriched self-signed cert: %+v", unv)
	}

	// Verify X25519MLKEM768 shows up in Algorithms as quantum_safe
	foundHybridAlgo := false
	for _, ab := range rep.Algorithms {
		if ab.Algorithm == "X25519MLKEM768" && ab.QuantumStatus == "quantum_safe" && ab.Count == 2 {
			foundHybridAlgo = true
		}
	}
	if !foundHybridAlgo {
		t.Errorf("expected X25519MLKEM768 quantum_safe in report.Algorithms, got %+v", rep.Algorithms)
	}

	// Verify priority migrations: healthy hybrid PQC endpoint must NOT be flagged,
	// while legacy fallback (CRITICAL) and unverified chain (self_signed) MUST be surfaced.
	var foundLegacyMig, foundChainMig, foundHealthyPQCMig bool
	for _, m := range rep.PriorityMigrations {
		if strings.Contains(m.Target, "pqc-gateway.internal") {
			foundHealthyPQCMig = true
		}
		if strings.Contains(m.Target, "legacy-fallback.internal") && m.Severity == "CRITICAL" && strings.Contains(m.Reason, "TLS 1.1") {
			foundLegacyMig = true
		}
		if strings.Contains(m.Target, "kubelet-selfsigned.internal") && strings.Contains(m.Reason, "self_signed") {
			foundChainMig = true
		}
	}
	if foundHealthyPQCMig {
		t.Errorf("healthy verified hybrid PQC endpoint should not be flagged as needing migration")
	}
	if !foundLegacyMig {
		t.Errorf("expected CRITICAL priority migration for TLS 1.1 fallback, got %+v", rep.PriorityMigrations)
	}
	if !foundChainMig {
		t.Errorf("expected priority migration for self_signed unverified chain, got %+v", rep.PriorityMigrations)
	}

	// Verify ExportCBOM preserves CycloneDX 1.6 TLS properties & hybrid PQC classification
	exported, err := store.ExportCBOM(ctx, admin)
	if err != nil {
		t.Fatalf("ExportCBOM failed: %v", err)
	}
	var foundExportedPQCProto, foundExportedLegacyProto bool
	for _, comp := range exported.Components {
		if comp.GetProperty("karon:cbom_asset_type") != "protocol" {
			continue
		}
		if comp.GetProperty("karon:tls_key_exchange") == "X25519MLKEM768" &&
			comp.GetProperty("karon:tls_hybrid_pqc") == "true" &&
			comp.GetProperty("karon:quantum_status") == "quantum_safe" {
			foundExportedPQCProto = true
		}
		if comp.GetProperty("karon:tls_legacy_fallback") == "true" &&
			comp.GetProperty("karon:quantum_status") == "weak_classic" {
			foundExportedLegacyProto = true
		}
	}
	if !foundExportedPQCProto || !foundExportedLegacyProto {
		t.Fatalf("ExportCBOM missing expected protocol assets: pqc=%v legacy=%v", foundExportedPQCProto, foundExportedLegacyProto)
	}
}
