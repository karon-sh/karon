package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

type tlsSnapshotMeta struct {
	KeyExchangeGroup         string
	HybridPQC                bool
	ChainVerified            bool
	ChainChecked             bool
	ChainLength              int
	ChainError               string
	LegacyTLSFallback        bool
	LegacyTLSVersion         string
	ClassicalFallbackAllowed bool
	HopScope                 string
}

// mergeSnapshotTLSProperties enriches TLSCertView rows with negotiated TLS key-exchange,
// hybrid PQC, chain verification, legacy fallback, and hop-scope metadata stored in
// CycloneDX 1.6 CBOM properties inside snapshots.raw_sbom_json (zero DB schema migrations).
func (s *Store) mergeSnapshotTLSProperties(ctx context.Context, tenantID string, certs []TLSCertView) {
	if len(certs) == 0 {
		return
	}
	rows, err := s.query(ctx, `
		SELECT app_id, host_id, raw_sbom_json
		FROM snapshots
		WHERE tenant_id = ? AND raw_sbom_json != ''
		  AND raw_sbom_json LIKE '%karon:tls_%'
		ORDER BY id DESC
		LIMIT 100
	`, tenantID)
	if err != nil {
		return
	}
	defer rows.Close()

	byHostPort := map[string]tlsSnapshotMeta{}
	byHostCN := map[string]tlsSnapshotMeta{}
	seenSnap := map[string]bool{}

	for rows.Next() {
		var appID, hostID, rawJSON string
		if rows.Scan(&appID, &hostID, &rawJSON) != nil {
			continue
		}
		snapKey := appID + "|" + hostID
		if seenSnap[snapKey] {
			continue
		}
		seenSnap[snapKey] = true
		indexSnapshotTLSMeta(rawJSON, hostID, byHostPort, byHostCN)
	}

	for i := range certs {
		c := &certs[i]
		meta, ok := lookupCertTLSMeta(*c, byHostPort, byHostCN)
		if !ok {
			continue
		}
		applyTLSMetaToView(c, meta)
	}
}

func indexSnapshotTLSMeta(rawJSON, hostID string, byHostPort, byHostCN map[string]tlsSnapshotMeta) {
	var bom model.CycloneDXBOM
	if json.Unmarshal([]byte(rawJSON), &bom) != nil {
		return
	}
	for _, comp := range bom.Components {
		if comp.Type != "cryptographic-asset" {
			continue
		}
		assetType := comp.GetProperty("karon:cbom_asset_type")
		if assetType != "certificate" && assetType != "protocol" {
			continue
		}
		meta, hasAny := extractComponentTLSMeta(comp)
		if !hasAny {
			continue
		}
		portStr := strings.TrimSpace(comp.GetProperty("karon:tls_port"))
		cn := extractTLSComponentSubjectCN(comp)
		if portStr != "" && cn != "" {
			key := hostID + "|" + portStr + "|" + strings.ToLower(cn)
			if _, exists := byHostPort[key]; !exists {
				byHostPort[key] = meta
			}
		}
		if portStr != "" {
			key := hostID + "|" + portStr
			if _, exists := byHostPort[key]; !exists {
				byHostPort[key] = meta
			}
		}
		if cn != "" {
			key := hostID + "|" + strings.ToLower(cn)
			if _, exists := byHostCN[key]; !exists {
				byHostCN[key] = meta
			}
		}
	}
}

func extractTLSComponentSubjectCN(comp model.CycloneDXComponent) string {
	if comp.CryptoProperties != nil && comp.CryptoProperties.CertificateProperties != nil {
		if cn := strings.TrimSpace(comp.CryptoProperties.CertificateProperties.SubjectName); cn != "" {
			return cn
		}
	}
	if cn := strings.TrimSpace(comp.GetProperty("karon:tls_subject_cn")); cn != "" {
		return cn
	}
	if comp.GetProperty("karon:cbom_asset_type") == "certificate" {
		return strings.TrimSpace(comp.Name)
	}
	return ""
}

func extractComponentTLSMeta(comp model.CycloneDXComponent) (tlsSnapshotMeta, bool) {
	var m tlsSnapshotMeta
	hasAny := false

	if v := strings.TrimSpace(comp.GetProperty("karon:tls_key_exchange")); v != "" {
		m.KeyExchangeGroup = v
		hasAny = true
	}
	if v := strings.TrimSpace(comp.GetProperty("karon:tls_hybrid_pqc")); v != "" {
		m.HybridPQC = strings.EqualFold(v, "true")
		hasAny = true
	}
	if v := strings.TrimSpace(comp.GetProperty("karon:tls_chain_verified")); v != "" {
		m.ChainChecked = true
		m.ChainVerified = strings.EqualFold(v, "true")
		hasAny = true
	}
	if v := strings.TrimSpace(comp.GetProperty("karon:tls_chain_length")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			m.ChainLength = n
			hasAny = true
		}
	}
	if v := strings.TrimSpace(comp.GetProperty("karon:tls_chain_error")); v != "" {
		m.ChainError = v
		hasAny = true
	}
	if strings.EqualFold(strings.TrimSpace(comp.GetProperty("karon:tls_legacy_fallback")), "true") {
		m.LegacyTLSFallback = true
		m.LegacyTLSVersion = strings.TrimSpace(comp.GetProperty("karon:tls_legacy_version"))
		hasAny = true
	}
	if strings.EqualFold(strings.TrimSpace(comp.GetProperty("karon:tls_classical_fallback")), "true") {
		m.ClassicalFallbackAllowed = true
		hasAny = true
	}
	if v := strings.TrimSpace(comp.GetProperty("karon:tls_hop_scope")); v != "" {
		m.HopScope = v
		hasAny = true
	}
	return m, hasAny
}

func lookupCertTLSMeta(c TLSCertView, byHostPort, byHostCN map[string]tlsSnapshotMeta) (tlsSnapshotMeta, bool) {
	portStr := strconv.FormatUint(uint64(c.Port), 10)
	lowCN := strings.ToLower(strings.TrimSpace(c.SubjectCN))
	if c.Port > 0 && lowCN != "" {
		if m, ok := byHostPort[c.HostID+"|"+portStr+"|"+lowCN]; ok {
			return m, true
		}
	}
	if c.Port > 0 {
		if m, ok := byHostPort[c.HostID+"|"+portStr]; ok {
			return m, true
		}
	}
	if lowCN != "" {
		if m, ok := byHostCN[c.HostID+"|"+lowCN]; ok {
			return m, true
		}
	}
	return tlsSnapshotMeta{}, false
}

func applyTLSMetaToView(c *TLSCertView, m tlsSnapshotMeta) {
	if m.KeyExchangeGroup != "" {
		c.KeyExchangeGroup = m.KeyExchangeGroup
	}
	if m.HybridPQC {
		c.HybridPQC = true
	}
	if m.ChainChecked {
		c.ChainVerified = m.ChainVerified
	}
	if m.ChainLength > 0 {
		c.ChainLength = m.ChainLength
	}
	if m.ChainError != "" {
		c.ChainError = m.ChainError
	}
	if m.LegacyTLSFallback {
		c.LegacyTLSFallback = true
		c.LegacyTLSVersion = m.LegacyTLSVersion
	}
	if m.ClassicalFallbackAllowed {
		c.ClassicalFallbackAllowed = true
	}
	if m.HopScope != "" {
		c.HopScope = m.HopScope
	}
	c.QuantumStatus = classifyServerTLSViewQuantumStatus(*c)
}

func isCertChainVerificationFailed(c TLSCertView) bool {
	return c.ChainError != "" || (c.ChainLength > 0 && !c.ChainVerified)
}

func recordCBOMCertKeyExchange(algoCounts map[string]*CBOMAlgorithmBreakdown, c TLSCertView) {
	if algoCounts == nil || strings.TrimSpace(c.KeyExchangeGroup) == "" {
		return
	}
	kex := strings.TrimSpace(c.KeyExchangeGroup)
	qs := "quantum_vulnerable"
	bits := 256
	if c.HybridPQC || isServerPQCAlgorithm(strings.ToUpper(kex)) {
		qs = "quantum_safe"
		bits = 768
		if strings.Contains(strings.ToUpper(kex), "1024") {
			bits = 1024
		}
	}
	ak := kex + "|" + qs
	entry, ok := algoCounts[ak]
	if !ok {
		entry = &CBOMAlgorithmBreakdown{
			Algorithm:     kex,
			PublicKeyAlgo: kex,
			KeySizeBits:   bits,
			QuantumStatus: qs,
		}
		algoCounts[ak] = entry
	}
	entry.Count++
}

func appendServerTLSViewCBOMProps(props []model.CycloneDXProperty, c TLSCertView) []model.CycloneDXProperty {
	if c.KeyExchangeGroup != "" {
		props = append(props,
			model.CycloneDXProperty{Name: "karon:tls_key_exchange", Value: c.KeyExchangeGroup},
			model.CycloneDXProperty{Name: "karon:tls_hybrid_pqc", Value: strconv.FormatBool(c.HybridPQC)},
		)
	} else if c.HybridPQC {
		props = append(props, model.CycloneDXProperty{Name: "karon:tls_hybrid_pqc", Value: "true"})
	}
	if c.ChainLength > 0 || c.ChainVerified || c.ChainError != "" {
		props = append(props, model.CycloneDXProperty{Name: "karon:tls_chain_verified", Value: strconv.FormatBool(c.ChainVerified)})
	}
	if c.ChainLength > 0 {
		props = append(props, model.CycloneDXProperty{Name: "karon:tls_chain_length", Value: strconv.Itoa(c.ChainLength)})
	}
	if c.ChainError != "" {
		props = append(props, model.CycloneDXProperty{Name: "karon:tls_chain_error", Value: c.ChainError})
	}
	if c.LegacyTLSFallback {
		props = append(props, model.CycloneDXProperty{Name: "karon:tls_legacy_fallback", Value: "true"})
		if c.LegacyTLSVersion != "" {
			props = append(props, model.CycloneDXProperty{Name: "karon:tls_legacy_version", Value: c.LegacyTLSVersion})
		}
	}
	if c.ClassicalFallbackAllowed {
		props = append(props, model.CycloneDXProperty{Name: "karon:tls_classical_fallback", Value: "true"})
	}
	if c.HopScope != "" {
		props = append(props, model.CycloneDXProperty{Name: "karon:tls_hop_scope", Value: c.HopScope})
	}
	if c.Port > 0 {
		props = append(props, model.CycloneDXProperty{Name: "karon:tls_port", Value: strconv.FormatUint(uint64(c.Port), 10)})
	}
	return props
}

func buildCBOMComponentsFromCerts(certs []TLSCertView) []model.CycloneDXComponent {
	var out []model.CycloneDXComponent
	seen := map[string]bool{}
	add := func(c model.CycloneDXComponent) {
		if c.BOMRef != "" {
			if seen[c.BOMRef] {
				return
			}
			seen[c.BOMRef] = true
		}
		out = append(out, c)
	}

	for _, c := range certs {
		addServerCertCBOMAssets(c, add)
	}
	return out
}

func addServerCertCBOMAssets(c TLSCertView, add func(model.CycloneDXComponent)) {
	pub := strings.TrimSpace(c.PublicKeyAlgo)
	if pub == "" {
		pub = inferAlgoFromSignature(c.SignatureAlgo)
	}
	qs := c.QuantumStatus
	if qs == "" {
		qs = classifyServerTLSViewQuantumStatus(c)
	}

	algoName := pub
	if c.KeySizeBits > 0 {
		algoName = fmt.Sprintf("%s-%d", pub, c.KeySizeBits)
	}
	if algoName == "" {
		algoName = "UNKNOWN"
	}
	pubRef := fmt.Sprintf("cbom:algo:%s", sanitizeCBOMToken(strings.ToLower(algoName)))
	paramSet := ""
	if c.KeySizeBits > 0 {
		paramSet = strconv.Itoa(c.KeySizeBits)
	}
	add(model.CycloneDXComponent{
		BOMRef:  pubRef,
		Type:    "cryptographic-asset",
		Name:    algoName,
		Version: paramSet,
		CryptoProperties: &model.CycloneDXCryptoProperties{
			AssetType: "algorithm",
			AlgorithmProperties: &model.CycloneDXAlgorithmProperties{
				Primitive:                serverCBOMPrimitiveForAlgo(pub),
				ParameterSetIdentifier:   paramSet,
				CryptoFunctions:          serverCBOMFunctionsForAlgo(pub),
				ClassicalSecurityLevel:   serverCBOMClassicalLevel(pub, c.KeySizeBits),
				NistQuantumSecurityLevel: serverCBOMNISTQuantumLevel(pub, c.KeySizeBits),
			},
		},
		Properties: []model.CycloneDXProperty{
			{Name: "karon:ecosystem", Value: "cbom"},
			{Name: "karon:cbom_asset_type", Value: "algorithm"},
			{Name: "karon:quantum_status", Value: classifyServerQuantumStatus(pub, c.KeySizeBits, "", false, "")},
		},
	})

	kexRef := addServerKeyExchangeCBOMAsset(c, add)
	sigRef := addServerSigAlgoCBOMAsset(c, add)
	add(buildServerCertCBOMAsset(c, pub, algoName, qs, sigRef, pubRef))
	if proto, ok := buildServerProtocolCBOMAsset(c, kexRef); ok {
		add(proto)
	}
}

func addServerKeyExchangeCBOMAsset(c TLSCertView, add func(model.CycloneDXComponent)) string {
	kex := strings.TrimSpace(c.KeyExchangeGroup)
	if kex == "" {
		return ""
	}
	kexRef := fmt.Sprintf("cbom:algo:%s", sanitizeCBOMToken(strings.ToLower(kex)))
	kexQS := "quantum_vulnerable"
	primitive := "key-agree"
	funcs := []string{"keygen", "keyderive"}
	nistLevel := 0
	paramSet := ""
	if c.HybridPQC || isServerPQCAlgorithm(strings.ToUpper(kex)) {
		kexQS = "quantum_safe"
		primitive = "kem"
		funcs = []string{"keygen", "encapsulate", "decapsulate"}
		nistLevel = serverCBOMNISTQuantumLevel(kex, 0)
		paramSet = "768"
		if strings.Contains(strings.ToUpper(kex), "1024") {
			paramSet = "1024"
		}
	}
	add(model.CycloneDXComponent{
		BOMRef:  kexRef,
		Type:    "cryptographic-asset",
		Name:    kex,
		Version: paramSet,
		CryptoProperties: &model.CycloneDXCryptoProperties{
			AssetType: "algorithm",
			AlgorithmProperties: &model.CycloneDXAlgorithmProperties{
				Primitive:                primitive,
				ParameterSetIdentifier:   paramSet,
				CryptoFunctions:          funcs,
				ClassicalSecurityLevel:   128,
				NistQuantumSecurityLevel: nistLevel,
			},
		},
		Properties: []model.CycloneDXProperty{
			{Name: "karon:ecosystem", Value: "cbom"},
			{Name: "karon:cbom_asset_type", Value: "algorithm"},
			{Name: "karon:quantum_status", Value: kexQS},
			{Name: "karon:tls_key_exchange", Value: kex},
			{Name: "karon:tls_hybrid_pqc", Value: strconv.FormatBool(c.HybridPQC)},
		},
	})
	return kexRef
}

func addServerSigAlgoCBOMAsset(c TLSCertView, add func(model.CycloneDXComponent)) string {
	if strings.TrimSpace(c.SignatureAlgo) == "" {
		return ""
	}
	sigRef := fmt.Sprintf("cbom:sig:%s", sanitizeCBOMToken(strings.ToLower(c.SignatureAlgo)))
	sigQS := "quantum_vulnerable"
	if c.WeakAlgo || isServerWeakSigAlgo(strings.ToUpper(c.SignatureAlgo)) {
		sigQS = "weak_classic"
	} else if isServerPQCAlgorithm(strings.ToUpper(c.SignatureAlgo)) {
		sigQS = "quantum_safe"
	}
	add(model.CycloneDXComponent{
		BOMRef: sigRef,
		Type:   "cryptographic-asset",
		Name:   c.SignatureAlgo,
		CryptoProperties: &model.CycloneDXCryptoProperties{
			AssetType: "algorithm",
			AlgorithmProperties: &model.CycloneDXAlgorithmProperties{
				Primitive:       "signature",
				CryptoFunctions: []string{"sign", "verify"},
			},
		},
		Properties: []model.CycloneDXProperty{
			{Name: "karon:ecosystem", Value: "cbom"},
			{Name: "karon:cbom_asset_type", Value: "algorithm"},
			{Name: "karon:quantum_status", Value: sigQS},
		},
	})
	return sigRef
}

func buildServerCertCBOMAsset(c TLSCertView, pub, algoName, qs, sigRef, pubRef string) model.CycloneDXComponent {
	certName := firstNonEmpty(c.SubjectCN, "tls-certificate")
	certRef := fmt.Sprintf("cbom:cert:%s:%s:%d:%s",
		sanitizeCBOMToken(strings.ToLower(c.AppID)),
		sanitizeCBOMToken(strings.ToLower(certName)),
		c.Port,
		sanitizeCBOMToken(c.NotAfter))
	certProps := []model.CycloneDXProperty{
		{Name: "karon:ecosystem", Value: "cbom"},
		{Name: "karon:cbom_asset_type", Value: "certificate"},
		{Name: "karon:quantum_status", Value: qs},
		{Name: "karon:app_id", Value: c.AppID},
		{Name: "karon:hostname", Value: c.Hostname},
	}
	if pub != "" {
		certProps = append(certProps, model.CycloneDXProperty{Name: "karon:public_key_algo", Value: pub})
	}
	if c.KeySizeBits > 0 {
		certProps = append(certProps, model.CycloneDXProperty{Name: "karon:key_size_bits", Value: strconv.Itoa(c.KeySizeBits)})
	}
	certProps = appendServerTLSViewCBOMProps(certProps, c)
	return model.CycloneDXComponent{
		BOMRef:  certRef,
		Type:    "cryptographic-asset",
		Name:    certName,
		Version: algoName,
		CryptoProperties: &model.CycloneDXCryptoProperties{
			AssetType: "certificate",
			CertificateProperties: &model.CycloneDXCertificateProperties{
				SubjectName:           c.SubjectCN,
				IssuerName:            c.Issuer,
				NotValidBefore:        c.NotBefore,
				NotValidAfter:         c.NotAfter,
				SignatureAlgorithmRef: sigRef,
				SubjectPublicKeyRef:   pubRef,
			},
		},
		Properties: certProps,
	}
}

func buildServerProtocolCBOMAsset(c TLSCertView, kexRef string) (model.CycloneDXComponent, bool) {
	if strings.TrimSpace(c.TLSVersion) == "" {
		return model.CycloneDXComponent{}, false
	}
	protoVer := serverNormalizeTLSVersion(c.TLSVersion)
	var suites []model.CycloneDXCipherSuite
	if strings.TrimSpace(c.CipherSuite) != "" {
		var algos []string
		if kexRef != "" {
			algos = []string{kexRef}
		}
		suites = []model.CycloneDXCipherSuite{{Name: c.CipherSuite, Algorithms: algos}}
	}
	protoQS := "quantum_vulnerable"
	if isServerWeakTLSVersion(c.TLSVersion) || c.LegacyTLSFallback {
		protoQS = "weak_classic"
	} else if c.HybridPQC {
		protoQS = "quantum_safe"
	}
	protoRef := fmt.Sprintf("cbom:protocol:tls-%s:%s:%d:%s",
		sanitizeCBOMToken(protoVer),
		sanitizeCBOMToken(strings.ToLower(c.AppID)),
		c.Port,
		sanitizeCBOMToken(strings.ToLower(c.CipherSuite)))
	protoProps := []model.CycloneDXProperty{
		{Name: "karon:ecosystem", Value: "cbom"},
		{Name: "karon:cbom_asset_type", Value: "protocol"},
		{Name: "karon:quantum_status", Value: protoQS},
		{Name: "karon:app_id", Value: c.AppID},
		{Name: "karon:hostname", Value: c.Hostname},
	}
	protoProps = appendServerTLSViewCBOMProps(protoProps, c)
	return model.CycloneDXComponent{
		BOMRef:  protoRef,
		Type:    "cryptographic-asset",
		Name:    c.TLSVersion,
		Version: protoVer,
		CryptoProperties: &model.CycloneDXCryptoProperties{
			AssetType: "protocol",
			ProtocolProperties: &model.CycloneDXProtocolProperties{
				Type:         "tls",
				Version:      protoVer,
				CipherSuites: suites,
			},
		},
		Properties: protoProps,
	}, true
}

func buildCBOMComponentFromCryptoLib(lib CBOMCryptoLibrary) model.CycloneDXComponent {
	ref := fmt.Sprintf("cbom:lib:%s@%s:%s",
		sanitizeCBOMToken(strings.ToLower(lib.Name)),
		sanitizeCBOMToken(lib.Version),
		sanitizeCBOMToken(strings.ToLower(lib.AppID)))
	props := []model.CycloneDXProperty{
		{Name: "karon:ecosystem", Value: "cbom"},
		{Name: "karon:cbom_asset_type", Value: "related-crypto-material"},
		{Name: "karon:crypto_library", Value: lib.Family},
		{Name: "karon:quantum_status", Value: lib.QuantumStatus},
		{Name: "karon:app_id", Value: lib.AppID},
		{Name: "karon:hostname", Value: lib.Hostname},
	}
	if lib.PURL != "" {
		props = append(props, model.CycloneDXProperty{Name: "karon:crypto_library_purl", Value: lib.PURL})
	}
	if lib.LoadedInMemory {
		props = append(props, model.CycloneDXProperty{Name: "karon:loaded_in_memory", Value: "true"})
	}
	if lib.PQCProvider != "" {
		props = append(props, model.CycloneDXProperty{Name: "karon:pqc_provider", Value: lib.PQCProvider})
	}
	if lib.PQCFFI {
		props = append(props, model.CycloneDXProperty{Name: "karon:pqc_ffi", Value: "true"})
	}
	if len(lib.PQCAlgorithms) > 0 {
		props = append(props, model.CycloneDXProperty{Name: "karon:pqc_algorithms", Value: strings.Join(lib.PQCAlgorithms, ",")})
	}
	return model.CycloneDXComponent{
		BOMRef:  ref,
		Type:    "cryptographic-asset",
		Name:    lib.Name,
		Version: lib.Version,
		PURL:    lib.PURL,
		CryptoProperties: &model.CycloneDXCryptoProperties{
			AssetType: "related-crypto-material",
		},
		Properties: props,
	}
}
