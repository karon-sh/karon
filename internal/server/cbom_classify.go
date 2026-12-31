package server

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

func classifyServerQuantumStatus(pubAlgo string, keyBits int, sigAlgo string, weakSig bool, tlsVer string) string {
	upperPub := strings.ToUpper(strings.TrimSpace(pubAlgo))
	upperSig := strings.ToUpper(strings.TrimSpace(sigAlgo))
	if weakSig || isServerWeakSigAlgo(upperSig) || isServerWeakTLSVersion(tlsVer) {
		return "weak_classic"
	}
	if upperPub == "DSA" || (upperPub == "RSA" && keyBits > 0 && keyBits < 2048) {
		return "weak_classic"
	}
	if isServerPQCAlgorithm(upperPub) || isServerPQCAlgorithm(upperSig) {
		return "quantum_safe"
	}
	return "quantum_vulnerable"
}

func classifyServerTLSCertInfoQuantumStatus(tc model.TLSCertInfo) string {
	base := classifyServerQuantumStatus(tc.PublicKeyAlgo, tc.KeySizeBits, tc.SignatureAlgo, tc.WeakAlgo, tc.TLSVersion)
	if base == "weak_classic" || tc.LegacyTLSFallback {
		return "weak_classic"
	}
	if base == "quantum_safe" || tc.HybridPQC || isServerPQCAlgorithm(strings.ToUpper(tc.KeyExchangeGroup)) {
		return "quantum_safe"
	}
	return base
}

func classifyServerTLSViewQuantumStatus(c TLSCertView) string {
	base := classifyServerQuantumStatus(c.PublicKeyAlgo, c.KeySizeBits, c.SignatureAlgo, c.WeakAlgo, c.TLSVersion)
	if base == "weak_classic" || c.LegacyTLSFallback {
		return "weak_classic"
	}
	if base == "quantum_safe" || c.HybridPQC || isServerPQCAlgorithm(strings.ToUpper(c.KeyExchangeGroup)) {
		return "quantum_safe"
	}
	return base
}

func inferAlgoFromSignature(sigAlgo string) string {
	u := strings.ToUpper(sigAlgo)
	switch {
	case strings.Contains(u, "ML-DSA"):
		return "ML-DSA"
	case strings.Contains(u, "ED25519"):
		return "Ed25519"
	case strings.Contains(u, "ECDSA"):
		return "ECDSA"
	case strings.Contains(u, "RSA"):
		return "RSA"
	case strings.Contains(u, "DSA"):
		return "DSA"
	default:
		return "UNKNOWN"
	}
}

func isServerWeakSigAlgo(upperSig string) bool {
	return strings.Contains(upperSig, "MD2") ||
		strings.Contains(upperSig, "MD5") ||
		strings.Contains(upperSig, "SHA1") ||
		strings.Contains(upperSig, "SHA-1")
}

func isServerWeakTLSVersion(tlsVer string) bool {
	u := strings.ToUpper(strings.TrimSpace(tlsVer))
	if u == "" {
		return false
	}
	return u == "TLS 1.0" || u == "TLS 1.1" ||
		u == "TLSV1" || u == "TLSV1.0" || u == "TLSV1.1" ||
		u == "SSL 3.0" || u == "SSLV3" || u == "SSL 2.0" || u == "SSLV2" ||
		strings.Contains(u, "TLS 1.0") || strings.Contains(u, "TLS 1.1") ||
		strings.Contains(u, "TLSV1.0") || strings.Contains(u, "TLSV1.1") ||
		strings.Contains(u, "SSL 3") || strings.Contains(u, "SSLV3") ||
		strings.Contains(u, "SSL 2") || strings.Contains(u, "SSLV2")
}

func isServerPQCAlgorithm(upper string) bool {
	for _, tok := range []string{"ML-KEM", "MLKEM", "ML-DSA", "SLH-DSA", "KYBER", "DILITHIUM", "SPHINCS", "FALCON"} {
		if strings.Contains(upper, tok) {
			return true
		}
	}
	return false
}

func matchServerPQCFFILibrary(lowName, lowPURL string) (string, bool) {
	if strings.Contains(lowName, "oqs-provider") || strings.Contains(lowName, "oqsprovider") ||
		strings.Contains(lowPURL, "oqs-provider") {
		return "oqs-provider", true
	}
	if strings.Contains(lowName, "liboqs") || strings.Contains(lowPURL, "liboqs") {
		return "liboqs", true
	}
	if lowName == "oqs-rs" || lowName == "oqs-sys" || lowName == "oqs" ||
		strings.HasPrefix(lowName, "oqs-rs") || strings.HasPrefix(lowName, "oqs-sys") ||
		strings.Contains(lowPURL, "/oqs-rs@") || strings.Contains(lowPURL, "/oqs-sys@") ||
		strings.Contains(lowPURL, "/oqs@") {
		return "liboqs", true
	}
	if strings.HasPrefix(lowName, "pqcrypto") || strings.Contains(lowPURL, "/pqcrypto") {
		return "pqcrypto", true
	}
	return "", false
}

func isPQCFFILibraryFamily(family string) bool {
	switch strings.ToLower(strings.TrimSpace(family)) {
	case "liboqs", "oqs-provider", "pqcrypto":
		return true
	default:
		return false
	}
}

func enrichPQCCryptoLibraryMeta(lib *CBOMCryptoLibrary) {
	if lib == nil {
		return
	}
	if !isPQCFFILibraryFamily(lib.Family) && !lib.PQCFFI && lib.PQCProvider == "" {
		return
	}
	lib.QuantumStatus = "quantum_safe"
	if len(lib.PQCAlgorithms) == 0 {
		lib.PQCAlgorithms = []string{"ML-KEM", "ML-DSA"}
	}
	if lib.PQCProvider == "" && (lib.Family == "liboqs" || lib.Family == "oqs-provider") {
		lib.PQCProvider = "liboqs"
	}
	low := strings.ToLower(lib.Name)
	if strings.Contains(low, "liboqs") || strings.Contains(low, "oqs-rs") || strings.Contains(low, "oqs-sys") || strings.HasPrefix(low, "pqcrypto") {
		lib.PQCFFI = true
	}
}

func matchServerCryptoLibrary(name, purl string) (string, bool) {
	lowName := strings.ToLower(strings.TrimSpace(name))
	lowPURL := strings.ToLower(strings.TrimSpace(purl))
	if lowName == "" {
		return "", false
	}
	if fam, ok := matchServerPQCFFILibrary(lowName, lowPURL); ok {
		return fam, true
	}
	if matchServerECPairingLibrary(lowName, lowPURL) {
		return "ec-pairing", true
	}
	if fam, ok := matchServerAcceleratedECCLibrary(lowName, lowPURL); ok {
		return fam, true
	}
	if fam, ok := matchServerSubstringCryptoLibrary(lowName, lowPURL); ok {
		return fam, true
	}
	return matchServerExactCryptoLibrary(lowName, lowPURL)
}

func matchServerSubstringCryptoLibrary(lowName, lowPURL string) (string, bool) {
	for _, lib := range []string{
		"openssl", "boringssl", "libressl", "bouncycastle", "bcprov",
		"gnutls", "libsodium", "libcrypto", "libssl", "crypto-js", "cryptojs",
		"wolfssl", "mbedtls", "node-forge", "pycryptodome", "pycryptodomex",
	} {
		if strings.Contains(lowName, lib) || strings.Contains(lowPURL, lib) {
			return normalizeCryptoLibFamily(lib), true
		}
	}
	return "", false
}

func normalizeCryptoLibFamily(lib string) string {
	switch lib {
	case "bcprov":
		return "bouncycastle"
	case "cryptojs":
		return "crypto-js"
	case "pycryptodomex":
		return "pycryptodome"
	default:
		return lib
	}
}

func matchServerExactCryptoLibrary(lowName, lowPURL string) (string, bool) {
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
	if lowName == "ring" || lowName == "rustls" || strings.Contains(lowPURL, "pkg:cargo/ring@") || strings.Contains(lowPURL, "pkg:cargo/rustls@") {
		return lowName, true
	}
	return "", false
}

func classifyServerCryptoLibQuantumStatus(family, ver string) string {
	if isPQCFFILibraryFamily(family) {
		return "quantum_safe"
	}
	if family == "ec-pairing" {
		return "weak_classic"
	}
	v := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(ver)), "v")
	switch family {
	case "openssl", "libssl", "libcrypto":
		if strings.HasPrefix(v, "1.0.") || strings.HasPrefix(v, "0.") {
			return "weak_classic"
		}
		if compareNumericVersions(v, "3.5") >= 0 && v != "" {
			return "quantum_safe"
		}
	case "libressl":
		if strings.HasPrefix(v, "2.") {
			return "weak_classic"
		}
	case "bouncycastle":
		if strings.HasPrefix(v, "1.5") || strings.HasPrefix(v, "1.4") {
			return "weak_classic"
		}
		if compareNumericVersions(v, "1.78") >= 0 && v != "" {
			return "quantum_safe"
		}
	case "crypto-js":
		if strings.HasPrefix(v, "3.") || strings.HasPrefix(v, "2.") {
			return "weak_classic"
		}
	}
	return "quantum_vulnerable"
}

func (s *Store) mergeSnapshotPQCProperties(
	ctx context.Context,
	tenantID string,
	appByID map[string]AppSummary,
	hostNameByID map[string]string,
	libs *[]CBOMCryptoLibrary,
	seenLib map[string]int,
) {
	rows, err := s.query(ctx, `
		SELECT app_id, host_id, raw_sbom_json
		FROM snapshots
		WHERE tenant_id = ? AND raw_sbom_json != ''
		  AND (raw_sbom_json LIKE '%pqc_provider%' OR raw_sbom_json LIKE '%pqc_ffi%')
		ORDER BY id DESC
		LIMIT 100
	`, tenantID)
	if err != nil {
		return
	}
	defer rows.Close()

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
		applySnapshotPQCComponents(rawJSON, appID, hostID, appByID, hostNameByID, libs, seenLib)
	}
}

func applySnapshotPQCComponents(
	rawJSON, defaultAppID, hostID string,
	appByID map[string]AppSummary,
	hostNameByID map[string]string,
	libs *[]CBOMCryptoLibrary,
	seenLib map[string]int,
) {
	var bom model.CycloneDXBOM
	if json.Unmarshal([]byte(rawJSON), &bom) != nil {
		return
	}
	for _, comp := range bom.Components {
		provider, isFFI, isPQC := extractComponentPQCProps(comp)
		if !isPQC {
			continue
		}
		aid := resolvePQCComponentAppID(comp, defaultAppID, appByID)
		app, ok := appByID[aid]
		if !ok {
			continue
		}
		key := aid + "|" + hostID + "|" + strings.ToLower(comp.Name) + "|" + comp.Version
		if idx, exists := seenLib[key]; exists {
			existing := &(*libs)[idx]
			existing.QuantumStatus = "quantum_safe"
			if provider != "" {
				existing.PQCProvider = provider
			}
			if isFFI {
				existing.PQCFFI = true
			}
			enrichPQCCryptoLibraryMeta(existing)
			continue
		}
		fam := firstNonEmpty(provider, "liboqs")
		lib := CBOMCryptoLibrary{
			AppID:          aid,
			AppName:        app.Name,
			Environment:    app.Environment,
			Team:           app.Team,
			HostID:         hostID,
			Hostname:       hostNameByID[hostID],
			Family:         fam,
			Name:           comp.Name,
			Version:        comp.Version,
			PURL:           comp.PURL,
			Ecosystem:      comp.GetProperty("karon:ecosystem"),
			LoadedInMemory: strings.EqualFold(comp.GetProperty("karon:loaded_in_memory"), "true"),
			QuantumStatus:  "quantum_safe",
			PQCProvider:    provider,
			PQCFFI:         isFFI,
			PQCAlgorithms:  []string{"ML-KEM", "ML-DSA"},
		}
		enrichPQCCryptoLibraryMeta(&lib)
		seenLib[key] = len(*libs)
		*libs = append(*libs, lib)
	}
}

func extractComponentPQCProps(comp model.CycloneDXComponent) (string, bool, bool) {
	provider := strings.ToLower(strings.TrimSpace(comp.GetProperty("karon:pqc_provider")))
	isFFI := strings.EqualFold(strings.TrimSpace(comp.GetProperty("karon:pqc_ffi")), "true")
	isPQC := isFFI || provider == "liboqs" || strings.Contains(provider, "oqs") || strings.Contains(provider, "pqcrypto")
	return provider, isFFI, isPQC
}

func resolvePQCComponentAppID(comp model.CycloneDXComponent, defaultAppID string, appByID map[string]AppSummary) string {
	if appName := strings.TrimSpace(comp.GetProperty("karon:app")); appName != "" {
		if defApp, ok := appByID[defaultAppID]; ok {
			candidate := makeAppID(appName, defApp.Environment)
			if _, exists := appByID[candidate]; exists {
				return candidate
			}
		}
	}
	return defaultAppID
}

func recordCBOMPQCAlgo(algoCounts map[string]*CBOMAlgorithmBreakdown, lib CBOMCryptoLibrary) {
	if algoCounts == nil {
		return
	}
	if !isPQCFFILibraryFamily(lib.Family) && !lib.PQCFFI && lib.PQCProvider == "" {
		return
	}
	const algoLabel = "ML-KEM / ML-DSA"
	ak := algoLabel + "|quantum_safe"
	entry, ok := algoCounts[ak]
	if !ok {
		entry = &CBOMAlgorithmBreakdown{
			Algorithm:     algoLabel,
			PublicKeyAlgo: "ML-KEM/ML-DSA",
			KeySizeBits:   768,
			QuantumStatus: "quantum_safe",
		}
		algoCounts[ak] = entry
	}
	entry.Count++
}

func serverCBOMPrimitiveForAlgo(algo string) string {
	u := strings.ToUpper(strings.TrimSpace(algo))
	switch {
	case strings.Contains(u, "ML-KEM") || strings.Contains(u, "MLKEM") || strings.Contains(u, "KYBER"):
		return "kem"
	case u == "RSA":
		return "pke"
	case u == "ECDSA" || u == "ED25519" || u == "DSA" || isServerPQCAlgorithm(u):
		return "signature"
	default:
		return "other"
	}
}

func serverCBOMFunctionsForAlgo(algo string) []string {
	switch serverCBOMPrimitiveForAlgo(algo) {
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

func serverCBOMClassicalLevel(algo string, bits int) int {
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
	if isServerPQCAlgorithm(u) {
		return 128
	}
	return 0
}

func serverCBOMNISTQuantumLevel(algo string, bits int) int {
	u := strings.ToUpper(strings.TrimSpace(algo))
	if !isServerPQCAlgorithm(u) {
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

func serverNormalizeTLSVersion(tlsVer string) string {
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

func sanitizeCBOMToken(s string) string {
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

// compareNumericVersions compares two dot-separated version strings (e.g. "17.0.9" vs "17", "3.10.2" vs "3.11").
// Returns -1 if a < b, 0 if equal, +1 if a > b.
func compareNumericVersions(a, b string) int {
	pa := parseVersionSegments(a)
	pb := parseVersionSegments(b)
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		va, vb := 0, 0
		if i < len(pa) {
			va = pa[i]
		}
		if i < len(pb) {
			vb = pb[i]
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}

func parseVersionSegments(raw string) []int {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.ToLower(s), "v")
	if s == "" {
		return nil
	}
	// Strip metadata/prerelease suffix after '-' or '+' or whitespace
	if idx := strings.IndexAny(s, "-+ "); idx >= 0 {
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		digits := p
		for i := 0; i < len(digits); i++ {
			if digits[i] < '0' || digits[i] > '9' {
				digits = digits[:i]
				break
			}
		}
		if digits == "" {
			out = append(out, 0)
			continue
		}
		n, err := strconv.Atoi(digits)
		if err != nil {
			n = 0
		}
		out = append(out, n)
	}
	return out
}
