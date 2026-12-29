package model

import (
	"encoding/json"
	"testing"
)

func TestCycloneDXComponentHelpers(t *testing.T) {
	c := CycloneDXComponent{
		Name: "express",
		Properties: []CycloneDXProperty{
			{Name: "karon:ecosystem", Value: "npm"},
			{Name: "karon:source_dir", Value: "/srv/api"},
		},
		Licenses: MakeLicenseChoices("MIT"),
	}
	if got := c.GetProperty("karon:ecosystem"); got != "npm" {
		t.Fatalf("GetProperty(ecosystem) = %q, want npm", got)
	}
	if got := c.GetProperty("missing"); got != "" {
		t.Fatalf("GetProperty(missing) = %q, want empty", got)
	}
	if got := c.PrimaryLicense(); got != "MIT" {
		t.Fatalf("PrimaryLicense() = %q, want MIT", got)
	}

	// Name-only license fallback & empty license handling
	c2 := CycloneDXComponent{
		Licenses: []CycloneDXLicenseChoice{{License: &CycloneDXLicense{Name: "Custom Commercial"}}},
	}
	if got := c2.PrimaryLicense(); got != "Custom Commercial" {
		t.Fatalf("PrimaryLicense(name fallback) = %q", got)
	}
	if got := MakeLicenseChoices(""); got != nil {
		t.Fatalf("MakeLicenseChoices('') = %v, want nil", got)
	}
	if got := (CycloneDXComponent{}).PrimaryLicense(); got != "" {
		t.Fatalf("empty PrimaryLicense() = %q, want empty", got)
	}
}

func TestCycloneDX16CBOMAndTLSCertInfoJSONRoundTrip(t *testing.T) {
	cert := TLSCertInfo{
		Port:            443,
		Source:          "loopback-tls",
		SubjectCN:       "api.karon.sh",
		Issuer:          "Let's Encrypt",
		NotBefore:       "2026-01-01T00:00:00Z",
		NotAfter:        "2026-04-01T00:00:00Z",
		DaysUntilExpiry: 90,
		SignatureAlgo:   "ECDSA-SHA256",
		Status:          "valid",
		PublicKeyAlgo:   "ECDSA",
		KeySizeBits:     256,
		TLSVersion:      "TLS 1.3",
		CipherSuite:     "TLS_AES_256_GCM_SHA384",
		QuantumStatus:   "quantum_vulnerable",
	}
	rawCert, err := json.Marshal(cert)
	if err != nil {
		t.Fatalf("marshal TLSCertInfo: %v", err)
	}
	var gotCert TLSCertInfo
	if err := json.Unmarshal(rawCert, &gotCert); err != nil {
		t.Fatalf("unmarshal TLSCertInfo: %v", err)
	}
	if gotCert.PublicKeyAlgo != "ECDSA" || gotCert.KeySizeBits != 256 ||
		gotCert.TLSVersion != "TLS 1.3" || gotCert.CipherSuite != "TLS_AES_256_GCM_SHA384" ||
		gotCert.QuantumStatus != "quantum_vulnerable" {
		t.Fatalf("TLSCertInfo roundtrip mismatch: %+v", gotCert)
	}

	bom := CycloneDXBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
		Components: []CycloneDXComponent{
			{
				BOMRef:  "cbom:cert:api.karon.sh:443",
				Type:    "cryptographic-asset",
				Name:    "api.karon.sh",
				Version: "ECDSA-256",
				CryptoProperties: &CycloneDXCryptoProperties{
					AssetType: "certificate",
					CertificateProperties: &CycloneDXCertificateProperties{
						SubjectName:           "api.karon.sh",
						IssuerName:            "Let's Encrypt",
						NotValidBefore:        "2026-01-01T00:00:00Z",
						NotValidAfter:         "2026-04-01T00:00:00Z",
						SignatureAlgorithmRef: "cbom:algo:ecdsa-sha256",
						SubjectPublicKeyRef:   "cbom:algo:ecdsa-256",
					},
				},
			},
			{
				BOMRef:  "cbom:algo:ml-dsa-65",
				Type:    "cryptographic-asset",
				Name:    "ML-DSA-65",
				Version: "65",
				CryptoProperties: &CycloneDXCryptoProperties{
					AssetType: "algorithm",
					AlgorithmProperties: &CycloneDXAlgorithmProperties{
						Primitive:                "signature",
						ParameterSetIdentifier:   "65",
						CryptoFunctions:          []string{"keygen", "sign", "verify"},
						ClassicalSecurityLevel:   192,
						NistQuantumSecurityLevel: 3,
					},
				},
			},
			{
				BOMRef:  "cbom:protocol:tls-1.3",
				Type:    "cryptographic-asset",
				Name:    "TLS 1.3",
				Version: "1.3",
				CryptoProperties: &CycloneDXCryptoProperties{
					AssetType: "protocol",
					ProtocolProperties: &CycloneDXProtocolProperties{
						Type:    "tls",
						Version: "1.3",
						CipherSuites: []CycloneDXCipherSuite{
							{Name: "TLS_AES_256_GCM_SHA384", Algorithms: []string{"AES-256-GCM", "SHA-384"}},
						},
					},
				},
			},
		},
	}

	rawBOM, err := json.Marshal(bom)
	if err != nil {
		t.Fatalf("marshal CycloneDX 1.6 CBOM: %v", err)
	}
	var gotBOM CycloneDXBOM
	if err := json.Unmarshal(rawBOM, &gotBOM); err != nil {
		t.Fatalf("unmarshal CycloneDX 1.6 CBOM: %v", err)
	}
	if gotBOM.SpecVersion != "1.6" || len(gotBOM.Components) != 3 {
		t.Fatalf("unexpected CBOM: %+v", gotBOM)
	}
	if gotBOM.Components[0].CryptoProperties == nil || gotBOM.Components[0].CryptoProperties.CertificateProperties.SubjectPublicKeyRef != "cbom:algo:ecdsa-256" {
		t.Fatalf("cert cryptoProperties mismatch: %+v", gotBOM.Components[0].CryptoProperties)
	}
	if gotBOM.Components[1].CryptoProperties.AlgorithmProperties.NistQuantumSecurityLevel != 3 {
		t.Fatalf("algo cryptoProperties mismatch: %+v", gotBOM.Components[1].CryptoProperties)
	}
	if gotBOM.Components[2].CryptoProperties.ProtocolProperties.CipherSuites[0].Name != "TLS_AES_256_GCM_SHA384" {
		t.Fatalf("protocol cryptoProperties mismatch: %+v", gotBOM.Components[2].CryptoProperties)
	}

	// Backward compatibility: CycloneDX 1.5 JSON without cryptoProperties unmarshals cleanly
	legacy15 := `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":"axios","version":"1.6.0","purl":"pkg:npm/axios@1.6.0"}]}`
	var gotLegacy CycloneDXBOM
	if err := json.Unmarshal([]byte(legacy15), &gotLegacy); err != nil {
		t.Fatalf("unmarshal legacy 1.5 BOM: %v", err)
	}
	if gotLegacy.SpecVersion != "1.5" || len(gotLegacy.Components) != 1 || gotLegacy.Components[0].CryptoProperties != nil {
		t.Fatalf("unexpected legacy 1.5 BOM: %+v", gotLegacy)
	}
}
