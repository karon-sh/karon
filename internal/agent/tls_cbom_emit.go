package agent

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

type cbomCollector struct {
	seen map[string]bool
	out  []model.CycloneDXComponent
}

func (c *cbomCollector) add(comp model.CycloneDXComponent) {
	if comp.BOMRef == "" || c.seen[comp.BOMRef] {
		return
	}
	c.seen[comp.BOMRef] = true
	c.out = append(c.out, comp)
}

// ExtractCBOMComponents emits CycloneDX 1.6 `type: "cryptographic-asset"` components for observed
// X.509 certificates, public-key algorithms, negotiated TLS key-exchange groups, TLS protocols,
// and detected cryptographic libraries.
func ExtractCBOMComponents(certs []model.TLSCertInfo, comps []model.CycloneDXComponent) []model.CycloneDXComponent {
	col := &cbomCollector{seen: make(map[string]bool)}

	// Respect any existing cryptographic-asset components already present in comps.
	for _, existing := range comps {
		if existing.Type == "cryptographic-asset" && existing.BOMRef != "" {
			col.seen[existing.BOMRef] = true
		}
	}
	for _, cert := range certs {
		collectCertCBOM(col, cert)
	}
	for _, comp := range comps {
		collectCryptoLibCBOM(col, comp)
	}
	for _, pqcComp := range ExtractPQCFFISBOMComponents(comps) {
		col.add(pqcComp)
	}
	return col.out
}

func collectCertCBOM(col *cbomCollector, c model.TLSCertInfo) {
	qStatus := c.QuantumStatus
	if qStatus == "" {
		qStatus = ClassifyTLSQuantumStatus(c)
	}
	pubKeyRef := addCBOMAlgorithm(col, c)
	kexRef := addCBOMKeyExchangeAlgorithm(col, c)
	col.add(buildCBOMCertComponent(c, qStatus, pubKeyRef))
	if protoComp, ok := buildCBOMProtocolComponent(c, kexRef); ok {
		col.add(protoComp)
	}
}

func addCBOMAlgorithm(col *cbomCollector, c model.TLSCertInfo) string {
	if c.PublicKeyAlgo == "" || strings.EqualFold(c.PublicKeyAlgo, "UNKNOWN") {
		return ""
	}
	algoLabel := c.PublicKeyAlgo
	paramSet := ""
	if c.KeySizeBits > 0 {
		paramSet = strconv.Itoa(c.KeySizeBits)
		algoLabel = fmt.Sprintf("%s-%d", c.PublicKeyAlgo, c.KeySizeBits)
	}
	pubKeyRef := "cbom:algo:" + sanitizeCBOMRef(strings.ToLower(algoLabel))
	algoStatus := ClassifyQuantumStatus(c.PublicKeyAlgo, c.KeySizeBits, "", false, "")
	col.add(model.CycloneDXComponent{
		BOMRef:  pubKeyRef,
		Type:    "cryptographic-asset",
		Name:    algoLabel,
		Version: firstStr(paramSet, "standard"),
		CryptoProperties: &model.CycloneDXCryptoProperties{
			AssetType: "algorithm",
			AlgorithmProperties: &model.CycloneDXAlgorithmProperties{
				Primitive:                cbomPrimitiveForAlgo(c.PublicKeyAlgo),
				ParameterSetIdentifier:   paramSet,
				CryptoFunctions:          cbomFunctionsForAlgo(c.PublicKeyAlgo),
				ClassicalSecurityLevel:   cbomClassicalSecurityLevel(c.PublicKeyAlgo, c.KeySizeBits),
				NistQuantumSecurityLevel: cbomNISTQuantumLevel(c.PublicKeyAlgo, c.KeySizeBits),
			},
		},
		Properties: []model.CycloneDXProperty{
			{Name: "karon:ecosystem", Value: "cbom"},
			{Name: "karon:scanner", Value: "karon-cbom"},
			{Name: "karon:cbom_asset_type", Value: "algorithm"},
			{Name: "karon:quantum_status", Value: algoStatus},
		},
	})
	return pubKeyRef
}

func addCBOMKeyExchangeAlgorithm(col *cbomCollector, c model.TLSCertInfo) string {
	kex := strings.TrimSpace(c.KeyExchangeGroup)
	if kex == "" {
		return ""
	}
	kexRef := "cbom:algo:" + sanitizeCBOMRef(strings.ToLower(kex))
	status := "quantum_vulnerable"
	primitive := "key-agree"
	funcs := []string{"keygen", "keyderive"}
	nistLevel := 0
	paramSet := ""
	if c.HybridPQC || isPQCAlgorithm(strings.ToUpper(kex)) {
		status = "quantum_safe"
		primitive = "kem"
		funcs = []string{"keygen", "encapsulate", "decapsulate"}
		nistLevel = cbomNISTQuantumLevel(kex, 0)
		if strings.Contains(strings.ToUpper(kex), "1024") {
			paramSet = "1024"
		} else {
			paramSet = "768"
		}
	}
	props := []model.CycloneDXProperty{
		{Name: "karon:ecosystem", Value: "cbom"},
		{Name: "karon:scanner", Value: "karon-cbom"},
		{Name: "karon:cbom_asset_type", Value: "algorithm"},
		{Name: "karon:quantum_status", Value: status},
		{Name: "karon:tls_key_exchange", Value: kex},
		{Name: "karon:tls_hybrid_pqc", Value: strconv.FormatBool(c.HybridPQC)},
	}
	col.add(model.CycloneDXComponent{
		BOMRef:  kexRef,
		Type:    "cryptographic-asset",
		Name:    kex,
		Version: firstStr(paramSet, "standard"),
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
		Properties: props,
	})
	return kexRef
}

func appendTLSProbeCBOMProps(props []model.CycloneDXProperty, c model.TLSCertInfo) []model.CycloneDXProperty {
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
	if c.TargetHost != "" {
		props = append(props, model.CycloneDXProperty{Name: "karon:tls_target_host", Value: c.TargetHost})
	}
	if c.Port > 0 {
		props = append(props, model.CycloneDXProperty{Name: "karon:tls_port", Value: strconv.FormatUint(uint64(c.Port), 10)})
	}
	return props
}

func buildCBOMCertComponent(c model.TLSCertInfo, qStatus, pubKeyRef string) model.CycloneDXComponent {
	sigAlgoRef := ""
	if strings.TrimSpace(c.SignatureAlgo) != "" {
		sigAlgoRef = "cbom:algo:" + sanitizeCBOMRef(strings.ToLower(c.SignatureAlgo))
	}
	certName := firstStr(c.SubjectCN, "tls-certificate")
	certVer := firstStr(c.PublicKeyAlgo, "x509")
	if c.PublicKeyAlgo != "" && c.KeySizeBits > 0 {
		certVer = fmt.Sprintf("%s-%d", c.PublicKeyAlgo, c.KeySizeBits)
	}
	certRef := fmt.Sprintf("cbom:cert:%s:%d:%s", sanitizeCBOMRef(strings.ToLower(certName)), c.Port, sanitizeCBOMRef(c.NotAfter))
	certProps := []model.CycloneDXProperty{
		{Name: "karon:ecosystem", Value: "cbom"},
		{Name: "karon:scanner", Value: "karon-cbom"},
		{Name: "karon:cbom_asset_type", Value: "certificate"},
		{Name: "karon:quantum_status", Value: qStatus},
	}
	if c.PublicKeyAlgo != "" {
		certProps = append(certProps, model.CycloneDXProperty{Name: "karon:public_key_algo", Value: c.PublicKeyAlgo})
	}
	if c.KeySizeBits > 0 {
		certProps = append(certProps, model.CycloneDXProperty{Name: "karon:key_size_bits", Value: strconv.Itoa(c.KeySizeBits)})
	}
	if c.ServedDir != "" {
		certProps = append(certProps, model.CycloneDXProperty{Name: "karon:source_dir", Value: c.ServedDir})
	}
	certProps = appendTLSProbeCBOMProps(certProps, c)
	return model.CycloneDXComponent{
		BOMRef:  certRef,
		Type:    "cryptographic-asset",
		Name:    certName,
		Version: certVer,
		CryptoProperties: &model.CycloneDXCryptoProperties{
			AssetType: "certificate",
			CertificateProperties: &model.CycloneDXCertificateProperties{
				SubjectName:           c.SubjectCN,
				IssuerName:            c.Issuer,
				NotValidBefore:        c.NotBefore,
				NotValidAfter:         c.NotAfter,
				SignatureAlgorithmRef: sigAlgoRef,
				SubjectPublicKeyRef:   pubKeyRef,
			},
		},
		Properties: certProps,
	}
}

func buildCBOMProtocolComponent(c model.TLSCertInfo, kexRef string) (model.CycloneDXComponent, bool) {
	if strings.TrimSpace(c.TLSVersion) == "" {
		return model.CycloneDXComponent{}, false
	}
	protoVer := normalizeTLSProtoVersion(c.TLSVersion)
	var suites []model.CycloneDXCipherSuite
	if strings.TrimSpace(c.CipherSuite) != "" {
		var algos []string
		if kexRef != "" {
			algos = []string{kexRef}
		}
		suites = []model.CycloneDXCipherSuite{{Name: c.CipherSuite, Algorithms: algos}}
	}
	protoStatus := "quantum_vulnerable"
	if isWeakTLSVersion(c.TLSVersion) || c.LegacyTLSFallback {
		protoStatus = "weak_classic"
	} else if c.HybridPQC {
		protoStatus = "quantum_safe"
	}
	protoRef := fmt.Sprintf("cbom:protocol:tls-%s:%d:%s", sanitizeCBOMRef(protoVer), c.Port, sanitizeCBOMRef(strings.ToLower(c.CipherSuite)))
	protoProps := []model.CycloneDXProperty{
		{Name: "karon:ecosystem", Value: "cbom"},
		{Name: "karon:scanner", Value: "karon-cbom"},
		{Name: "karon:cbom_asset_type", Value: "protocol"},
		{Name: "karon:quantum_status", Value: protoStatus},
	}
	if c.SubjectCN != "" {
		protoProps = append(protoProps, model.CycloneDXProperty{Name: "karon:tls_subject_cn", Value: c.SubjectCN})
	}
	if c.ServedDir != "" {
		protoProps = append(protoProps, model.CycloneDXProperty{Name: "karon:source_dir", Value: c.ServedDir})
	}
	protoProps = appendTLSProbeCBOMProps(protoProps, c)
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

func collectCryptoLibCBOM(col *cbomCollector, c model.CycloneDXComponent) {
	if c.Type == "cryptographic-asset" || c.Name == "" {
		return
	}
	libFamily, ok := matchCryptoLibrary(c)
	if !ok {
		return
	}
	appName := c.GetProperty("karon:app")
	srcDir := c.GetProperty("karon:source_dir")
	libRef := fmt.Sprintf("cbom:lib:%s@%s:%s", sanitizeCBOMRef(strings.ToLower(c.Name)), sanitizeCBOMRef(c.Version), sanitizeCBOMRef(appName))
	libProps := []model.CycloneDXProperty{
		{Name: "karon:ecosystem", Value: "cbom"},
		{Name: "karon:scanner", Value: "karon-cbom"},
		{Name: "karon:cbom_asset_type", Value: "related-crypto-material"},
		{Name: "karon:crypto_library", Value: libFamily},
		{Name: "karon:quantum_status", Value: classifyCryptoLibQuantumStatus(libFamily, c.Version)},
	}
	if c.PURL != "" {
		libProps = append(libProps, model.CycloneDXProperty{Name: "karon:crypto_library_purl", Value: c.PURL})
	}
	if srcDir != "" {
		libProps = append(libProps, model.CycloneDXProperty{Name: "karon:source_dir", Value: srcDir})
	}
	if appName != "" {
		libProps = append(libProps, model.CycloneDXProperty{Name: "karon:app", Value: appName})
	}
	col.add(model.CycloneDXComponent{
		BOMRef:  libRef,
		Type:    "cryptographic-asset",
		Name:    c.Name,
		Version: c.Version,
		CryptoProperties: &model.CycloneDXCryptoProperties{
			AssetType: "related-crypto-material",
		},
		Properties: libProps,
	})
}

// AppendCBOMComponents appends deduplicated CycloneDX 1.6 CBOM cryptographic-asset components
// derived from TLS certificates and existing SBOM libraries onto bom.
func AppendCBOMComponents(bom *model.CycloneDXBOM, certs []model.TLSCertInfo) {
	if bom == nil {
		return
	}
	cbomComps := ExtractCBOMComponents(certs, bom.Components)
	if len(cbomComps) == 0 {
		return
	}
	existing := make(map[string]bool, len(bom.Components))
	for _, c := range bom.Components {
		if c.BOMRef != "" {
			existing[c.BOMRef] = true
		}
	}
	for _, c := range cbomComps {
		if c.BOMRef != "" && existing[c.BOMRef] {
			continue
		}
		if c.BOMRef != "" {
			existing[c.BOMRef] = true
		}
		bom.Components = append(bom.Components, c)
	}
}

func matchCryptoLibrary(c model.CycloneDXComponent) (string, bool) {
	lowName := strings.ToLower(strings.TrimSpace(c.Name))
	lowPURL := strings.ToLower(strings.TrimSpace(c.PURL))

	for _, lib := range []string{
		"openssl", "boringssl", "libressl", "bouncycastle", "bcprov",
		"gnutls", "libsodium", "libcrypto", "libssl",
	} {
		if strings.Contains(lowName, lib) || strings.Contains(lowPURL, lib) {
			if lib == "bcprov" {
				return "bouncycastle", true
			}
			return lib, true
		}
	}

	if lowName == "cryptography" ||
		strings.HasPrefix(lowName, "python3-cryptography") ||
		strings.HasPrefix(lowName, "python-cryptography") ||
		strings.Contains(lowPURL, "/cryptography@") {
		return "cryptography", true
	}

	if lowName == "nss" || lowName == "libnss" || lowName == "libnss3" || lowName == "mozilla-nss" ||
		strings.HasPrefix(lowName, "nss-") || strings.HasPrefix(lowName, "libnss3-") ||
		strings.Contains(lowPURL, "/nss@") || strings.Contains(lowPURL, "/libnss3@") {
		return "nss", true
	}

	return "", false
}

func classifyCryptoLibQuantumStatus(libFamily, ver string) string {
	v := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(ver)), "v")
	switch libFamily {
	case "openssl", "libssl", "libcrypto":
		if strings.HasPrefix(v, "1.0.") || strings.HasPrefix(v, "0.") {
			return "weak_classic"
		}
		if maj, min, ok := parseMajorMinor(v); ok && (maj > 3 || (maj == 3 && min >= 5)) {
			return "quantum_safe"
		}
	case "libressl":
		if strings.HasPrefix(v, "2.") {
			return "weak_classic"
		}
	}
	return "quantum_vulnerable"
}

func parseMajorMinor(v string) (int, int, bool) {
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return 0, 0, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	minStr := parts[1]
	for i := 0; i < len(minStr); i++ {
		if minStr[i] < '0' || minStr[i] > '9' {
			minStr = minStr[:i]
			break
		}
	}
	min, err2 := strconv.Atoi(minStr)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return maj, min, true
}

func cbomPrimitiveForAlgo(algo string) string {
	u := strings.ToUpper(strings.TrimSpace(algo))
	switch {
	case strings.Contains(u, "ML-KEM") || strings.Contains(u, "MLKEM") || strings.Contains(u, "KYBER"):
		return "kem"
	case u == "RSA":
		return "pke"
	case u == "ECDSA" || u == "ED25519" || u == "DSA" || isPQCAlgorithm(u):
		return "signature"
	default:
		return "other"
	}
}

func cbomFunctionsForAlgo(algo string) []string {
	switch cbomPrimitiveForAlgo(algo) {
	case "kem":
		return []string{"keygen", "encapsulate", "decapsulate"}
	case "pke":
		return []string{"keygen", "sign", "verify", "encrypt", "decrypt"}
	case "signature":
		return []string{"keygen", "sign", "verify"}
	default:
		return nil
	}
}

func cbomClassicalSecurityLevel(algo string, bits int) int {
	u := strings.ToUpper(strings.TrimSpace(algo))
	switch u {
	case "RSA":
		switch {
		case bits >= 4096:
			return 152
		case bits >= 3072:
			return 128
		case bits >= 2048:
			return 112
		case bits >= 1024:
			return 80
		}
	case "ECDSA":
		switch {
		case bits >= 521:
			return 256
		case bits >= 384:
			return 192
		case bits >= 256:
			return 128
		}
	case "ED25519":
		return 128
	case "DSA":
		if bits >= 2048 {
			return 112
		}
		return 80
	}
	if isPQCAlgorithm(u) {
		return 128
	}
	return 0
}

func cbomNISTQuantumLevel(algo string, bits int) int {
	u := strings.ToUpper(strings.TrimSpace(algo))
	if !isPQCAlgorithm(u) {
		return 0
	}
	switch {
	case strings.Contains(u, "87") || strings.Contains(u, "1024") || bits >= 1024:
		return 5
	case strings.Contains(u, "65") || strings.Contains(u, "768") || bits >= 768:
		return 3
	default:
		return 1
	}
}

func normalizeTLSProtoVersion(tlsVer string) string {
	s := strings.TrimSpace(tlsVer)
	upper := strings.ToUpper(s)
	switch {
	case strings.Contains(upper, "1.3"):
		return "1.3"
	case strings.Contains(upper, "1.2"):
		return "1.2"
	case strings.Contains(upper, "1.1"):
		return "1.1"
	case strings.Contains(upper, "1.0") || upper == "TLSV1":
		return "1.0"
	case strings.Contains(upper, "3.0") || upper == "SSLV3":
		return "3.0"
	case strings.Contains(upper, "2.0") || upper == "SSLV2":
		return "2.0"
	default:
		return s
	}
}

func sanitizeCBOMRef(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "none"
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
			ch == '.' || ch == '-' || ch == '_' || ch == '@' {
			b.WriteByte(ch)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}
