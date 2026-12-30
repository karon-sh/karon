package agent

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

var (
	reNginxSSLCert      = regexp.MustCompile(`(?i)\bssl_certificate\s+(?:"([^"]+)"|'([^']+)'|([^;\s]+))\s*;`)
	reNginxSSLProtocols = regexp.MustCompile(`(?i)\bssl_protocols\s+([^;]+);`)
	reNginxSSLCiphers   = regexp.MustCompile(`(?i)\bssl_ciphers\s+(?:"([^"]+)"|'([^']+)'|([^;]+))\s*;`)
	reApacheSSLCert     = regexp.MustCompile(`(?i)\bSSLCertificateFile\s+(?:"([^"]+)"|'([^']+)'|([^"'\s#]+))`)
	reApacheSSLProtocol = regexp.MustCompile(`(?i)\bSSLProtocol\s+([^\r\n]+)`)
	reApacheSSLCipher   = regexp.MustCompile(`(?i)\bSSLCipherSuite\s+(?:"([^"]+)"|'([^']+)'|([^\s#]+))`)
	commonTLSPorts      = map[uint32]bool{
		443: true, 636: true, 993: true, 995: true,
		4443: true, 6443: true, 8443: true, 8444: true, 9443: true, 9444: true, 10443: true,
	}
)

type webServerTLSConfig struct {
	CertPath    string
	TLSVersion  string
	CipherSuite string
}

// CollectTLSCerts inspects X.509 certificates passively from web server configs / served PEM files
// and optionally via fast read-only local loopback TLS handshakes on discovered TLS ports.
func CollectTLSCerts(procs []model.ProcessInfo, enableLoopbackProbe bool) []model.TLSCertInfo {
	var certs []model.TLSCertInfo
	seen := map[string]bool{}
	now := time.Now().UTC()

	addCert := func(c model.TLSCertInfo) {
		key := fmt.Sprintf("%s|%d|%s|%s", c.SubjectCN, c.Port, c.NotAfter, c.ServedDir)
		if seen[key] {
			return
		}
		seen[key] = true
		certs = append(certs, c)
	}

	probedPorts := map[uint32]bool{}
	for _, p := range procs {
		// 1. Passive Nginx / Apache SSL certificate & protocol/cipher config inspection (zero network packets)
		if p.Runtime == "nginx" || p.Runtime == "apache" {
			for _, cfg := range findWebServerTLSConfigs(p.Runtime, p.Cmdline) {
				if ci, ok := ParsePEMCertFile(cfg.CertPath, p.Runtime+"-config", 443, p.Name, p.ServedDir, now); ok {
					if cfg.TLSVersion != "" {
						ci.TLSVersion = cfg.TLSVersion
					}
					if cfg.CipherSuite != "" {
						ci.CipherSuite = cfg.CipherSuite
					}
					ci.QuantumStatus = ClassifyQuantumStatus(ci.PublicKeyAlgo, ci.KeySizeBits, ci.SignatureAlgo, ci.WeakAlgo, ci.TLSVersion)
					addCert(ci)
				}
			}
		}

		// 2. Passive PEM cert files inside served directory (top-level or certs/ssl subdir, max 3 files)
		if p.ServedDir != "" && dirExists(p.ServedDir) {
			found := 0
			for _, pattern := range []string{"*.crt", "*.pem", "certs/*.crt", "certs/*.pem", "ssl/*.crt", "ssl/*.pem"} {
				matches, _ := filepath.Glob(filepath.Join(p.ServedDir, pattern))
				for _, m := range matches {
					if found >= 3 {
						break
					}
					lower := strings.ToLower(filepath.Base(m))
					if strings.Contains(lower, "key") {
						continue // never read private keys
					}
					if ci, ok := ParsePEMCertFile(m, "pem-file", 0, p.Name, p.ServedDir, now); ok {
						addCert(ci)
						found++
					}
				}
			}
		}

		// 3. Optional fast read-only loopback TLS handshake on known TLS ports (strictly 127.0.0.1, 800ms timeout)
		if enableLoopbackProbe {
			for _, port := range p.ListeningPorts {
				if !commonTLSPorts[port] || probedPorts[port] {
					continue
				}
				probedPorts[port] = true
				if ci, ok := ProbeLocalTLSPort("127.0.0.1", port, p.Name, p.ServedDir, now); ok {
					addCert(ci)
				}
			}
		}
	}

	return certs
}

// ParsePEMCertFile parses the leaf X.509 certificate from a PEM file on disk (never reads private keys).
func ParsePEMCertFile(path, source string, port uint32, procName, servedDir string, now time.Time) (model.TLSCertInfo, bool) {
	data, err := readFileCapped(path, 256*1024)
	if err != nil {
		return model.TLSCertInfo{}, false
	}
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		return buildTLSCertInfo(cert, port, source, procName, servedDir, now), true
	}
	return model.TLSCertInfo{}, false
}

// ProbeLocalTLSPort performs a fast read-only TLS handshake strictly against a local address to inspect the leaf cert,
// negotiated TLS protocol version, and cipher suite.
func ProbeLocalTLSPort(host string, port uint32, procName, servedDir string, now time.Time) (model.TLSCertInfo, bool) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	dialer := &net.Dialer{Timeout: 800 * time.Millisecond}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true,             // read-only cert observation (we want to detect expired & self-signed certs too)
		MinVersion:         tls.VersionTLS10, // allow observing legacy TLS 1.0/1.1 listeners passively
	})
	if err != nil {
		return model.TLSCertInfo{}, false
	}
	defer conn.Close()

	return buildTLSCertInfoFromState(conn.ConnectionState(), port, procName, servedDir, now)
}

func buildTLSCertInfoFromState(state tls.ConnectionState, port uint32, procName, servedDir string, now time.Time) (model.TLSCertInfo, bool) {
	if len(state.PeerCertificates) == 0 {
		return model.TLSCertInfo{}, false
	}
	ci := buildTLSCertInfo(state.PeerCertificates[0], port, "loopback-tls", procName, servedDir, now)
	ci.TLSVersion = tls.VersionName(state.Version)
	ci.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	ci.QuantumStatus = ClassifyQuantumStatus(ci.PublicKeyAlgo, ci.KeySizeBits, ci.SignatureAlgo, ci.WeakAlgo, ci.TLSVersion)
	return ci, true
}

func buildTLSCertInfo(cert *x509.Certificate, port uint32, source, procName, servedDir string, now time.Time) model.TLSCertInfo {
	cn := cert.Subject.CommonName
	if cn == "" && len(cert.DNSNames) > 0 {
		cn = cert.DNSNames[0]
	}
	if cn == "" {
		cn = cert.Subject.String()
	}
	issuer := cert.Issuer.CommonName
	if issuer == "" {
		issuer = cert.Issuer.String()
	}

	daysLeft := int(cert.NotAfter.Sub(now).Hours() / 24)
	isExpired := now.After(cert.NotAfter)
	subjStr := strings.TrimSpace(cert.Subject.String())
	isSelfSigned := subjStr != "" && cert.Issuer.String() == cert.Subject.String()
	sigAlgo := cert.SignatureAlgorithm.String()
	upperSig := strings.ToUpper(sigAlgo)
	weakAlgo := cert.SignatureAlgorithm == x509.MD2WithRSA ||
		cert.SignatureAlgorithm == x509.MD5WithRSA ||
		cert.SignatureAlgorithm == x509.SHA1WithRSA ||
		cert.SignatureAlgorithm == x509.DSAWithSHA1 ||
		cert.SignatureAlgorithm == x509.ECDSAWithSHA1 ||
		isWeakSigAlgo(upperSig)

	pubAlgo, keyBits := extractPublicKeyInfo(cert)
	quantumStatus := ClassifyQuantumStatus(pubAlgo, keyBits, sigAlgo, weakAlgo, "")

	status := "valid"
	switch {
	case isExpired:
		status = "expired"
	case daysLeft <= 14:
		status = "expiring_soon"
	case daysLeft <= 30:
		status = "warning"
	}

	return model.TLSCertInfo{
		Port:            port,
		Source:          source,
		SubjectCN:       cn,
		Issuer:          issuer,
		NotBefore:       cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:        cert.NotAfter.UTC().Format(time.RFC3339),
		DaysUntilExpiry: daysLeft,
		IsExpired:       isExpired,
		IsSelfSigned:    isSelfSigned,
		SignatureAlgo:   sigAlgo,
		WeakAlgo:        weakAlgo,
		Status:          status,
		ProcessName:     procName,
		ServedDir:       servedDir,
		PublicKeyAlgo:   pubAlgo,
		KeySizeBits:     keyBits,
		QuantumStatus:   quantumStatus,
	}
}

func extractPublicKeyInfo(cert *x509.Certificate) (string, int) {
	if cert == nil {
		return "UNKNOWN", 0
	}
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if k != nil && k.N != nil {
			return "RSA", k.N.BitLen()
		}
		return "RSA", 0
	case *ecdsa.PublicKey:
		if k != nil && k.Curve != nil && k.Curve.Params() != nil {
			return "ECDSA", k.Curve.Params().BitSize
		}
		return "ECDSA", 0
	case ed25519.PublicKey:
		bits := len(k) * 8
		if bits == 0 {
			bits = 256
		}
		return "Ed25519", bits
	case *dsa.PublicKey:
		if k != nil && k.P != nil {
			return "DSA", k.P.BitLen()
		}
		return "DSA", 0
	}
	switch cert.PublicKeyAlgorithm {
	case x509.RSA:
		return "RSA", 0
	case x509.ECDSA:
		return "ECDSA", 0
	case x509.Ed25519:
		return "Ed25519", 256
	case x509.DSA:
		return "DSA", 0
	default:
		if s := strings.TrimSpace(cert.PublicKeyAlgorithm.String()); s != "" && s != "0" {
			return s, 0
		}
		return "UNKNOWN", 0
	}
}

// ClassifyQuantumStatus classifies cryptographic posture into "weak_classic", "quantum_safe",
// or "quantum_vulnerable" based on public key algorithm, key size, signature algorithm, and TLS protocol version.
func ClassifyQuantumStatus(pubAlgo string, keyBits int, sigAlgo string, weakSig bool, tlsVer string) string {
	upperPub := strings.ToUpper(strings.TrimSpace(pubAlgo))
	upperSig := strings.ToUpper(strings.TrimSpace(sigAlgo))

	if weakSig || isWeakSigAlgo(upperSig) || isWeakTLSVersion(tlsVer) {
		return "weak_classic"
	}
	if upperPub == "DSA" || (upperPub == "RSA" && keyBits > 0 && keyBits < 2048) {
		return "weak_classic"
	}
	if isPQCAlgorithm(upperPub) || isPQCAlgorithm(upperSig) {
		return "quantum_safe"
	}
	return "quantum_vulnerable"
}

func isWeakSigAlgo(upperSig string) bool {
	return strings.Contains(upperSig, "MD2") ||
		strings.Contains(upperSig, "MD5") ||
		strings.Contains(upperSig, "SHA1") ||
		strings.Contains(upperSig, "SHA-1")
}

func isWeakTLSVersion(tlsVer string) bool {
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

func isPQCAlgorithm(upper string) bool {
	for _, tok := range []string{"ML-KEM", "ML-DSA", "SLH-DSA", "KYBER", "DILITHIUM", "SPHINCS", "FALCON"} {
		if strings.Contains(upper, tok) {
			return true
		}
	}
	return false
}

func findWebServerCertPaths(rt, cmdline string) []string {
	entries := findWebServerTLSConfigs(rt, cmdline)
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.CertPath)
	}
	return out
}

func findWebServerTLSConfigs(rt, cmdline string) []webServerTLSConfig {
	var cfgPaths []string
	if rt == "nginx" {
		cfgPaths = append(cfgPaths, "/etc/nginx/nginx.conf")
		if globs, _ := filepath.Glob("/etc/nginx/conf.d/*.conf"); len(globs) > 0 {
			cfgPaths = append(cfgPaths, globs...)
		}
		if globs, _ := filepath.Glob("/etc/nginx/sites-enabled/*"); len(globs) > 0 {
			cfgPaths = append(cfgPaths, globs...)
		}
	} else if rt == "apache" {
		cfgPaths = append(cfgPaths, "/etc/apache2/sites-enabled/default-ssl.conf", "/etc/httpd/conf.d/ssl.conf")
	}

	// Extract explicit -c <conf> or -f <conf> if present in cmdline
	fields := strings.Fields(cmdline)
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "-c" || fields[i] == "-f" {
			cfgPaths = append([]string{fields[i+1]}, cfgPaths...)
		}
	}

	var out []webServerTLSConfig
	seen := map[string]bool{}
	var globalTLSVersion, globalCipherSuite string

	for _, cfg := range cfgPaths {
		data, err := readFileCapped(cfg, 256*1024)
		if err != nil {
			continue
		}
		certPaths, tlsVer, cipher := parseWebServerTLSConfigContent(rt, string(data))
		if globalTLSVersion == "" && tlsVer != "" {
			globalTLSVersion = tlsVer
		}
		if globalCipherSuite == "" && cipher != "" {
			globalCipherSuite = cipher
		}
		effVer := firstStr(tlsVer, globalTLSVersion)
		effCipher := firstStr(cipher, globalCipherSuite)
		for _, p := range certPaths {
			if p != "" && !seen[p] && fileExists(p) {
				seen[p] = true
				out = append(out, webServerTLSConfig{
					CertPath:    p,
					TLSVersion:  effVer,
					CipherSuite: effCipher,
				})
			}
		}
	}
	return out
}

func parseWebServerTLSConfigContent(rt, content string) (certPaths []string, tlsVersion string, cipherSuite string) {
	reCert := reNginxSSLCert
	reProto := reNginxSSLProtocols
	reCipher := reNginxSSLCiphers
	if rt == "apache" {
		reCert = reApacheSSLCert
		reProto = reApacheSSLProtocol
		reCipher = reApacheSSLCipher
	}

	for _, line := range strings.Split(content, "\n") {
		active := stripHashCommentOutsideQuotes(line)
		if strings.TrimSpace(active) == "" {
			continue
		}
		for _, m := range reCert.FindAllStringSubmatch(active, 10) {
			if len(m) < 4 {
				continue
			}
			if p := strings.TrimSpace(firstStr(m[1], m[2], m[3])); p != "" {
				certPaths = append(certPaths, p)
			}
		}
		if m := reProto.FindStringSubmatch(active); len(m) >= 2 {
			var parsed string
			if rt == "apache" {
				parsed = parseApacheSSLProtocol(m[1])
			} else {
				parsed = parseNginxSSLProtocols(m[1])
			}
			if parsed != "" && (tlsVersion == "" || tlsVersionRank(parsed) < tlsVersionRank(tlsVersion)) {
				tlsVersion = parsed
			}
		}
		if cipherSuite == "" {
			if m := reCipher.FindStringSubmatch(active); len(m) >= 4 {
				cipherSuite = strings.TrimSpace(firstStr(m[1], m[2], m[3]))
			}
		}
	}
	return certPaths, tlsVersion, cipherSuite
}

func parseNginxSSLProtocols(raw string) string {
	enabled := map[string]bool{}
	for _, tok := range strings.Fields(raw) {
		switch strings.ToLower(strings.Trim(tok, `"'`)) {
		case "sslv2":
			enabled["SSL 2.0"] = true
		case "sslv3":
			enabled["SSL 3.0"] = true
		case "tlsv1", "tlsv1.0":
			enabled["TLS 1.0"] = true
		case "tlsv1.1":
			enabled["TLS 1.1"] = true
		case "tlsv1.2":
			enabled["TLS 1.2"] = true
		case "tlsv1.3":
			enabled["TLS 1.3"] = true
		}
	}
	return weakestEnabledTLS(enabled)
}

func parseApacheSSLProtocol(raw string) string {
	enabled := map[string]bool{}
	for _, tok := range strings.Fields(raw) {
		t := strings.ToLower(strings.Trim(tok, `"'`))
		if t == "" {
			continue
		}
		enable := true
		if strings.HasPrefix(t, "-") {
			enable = false
			t = strings.TrimPrefix(t, "-")
		} else if strings.HasPrefix(t, "+") {
			t = strings.TrimPrefix(t, "+")
		}
		switch t {
		case "all":
			for _, v := range []string{"SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"} {
				enabled[v] = enable
			}
		case "sslv2":
			enabled["SSL 2.0"] = enable
		case "sslv3":
			enabled["SSL 3.0"] = enable
		case "tlsv1", "tlsv1.0":
			enabled["TLS 1.0"] = enable
		case "tlsv1.1":
			enabled["TLS 1.1"] = enable
		case "tlsv1.2":
			enabled["TLS 1.2"] = enable
		case "tlsv1.3":
			enabled["TLS 1.3"] = enable
		}
	}
	return weakestEnabledTLS(enabled)
}

func weakestEnabledTLS(enabled map[string]bool) string {
	for _, v := range []string{"SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"} {
		if enabled[v] {
			return v
		}
	}
	return ""
}

func tlsVersionRank(v string) int {
	switch strings.ToUpper(strings.TrimSpace(v)) {
	case "SSL 2.0":
		return 1
	case "SSL 3.0":
		return 2
	case "TLS 1.0":
		return 3
	case "TLS 1.1":
		return 4
	case "TLS 1.2":
		return 5
	case "TLS 1.3":
		return 6
	default:
		return 99
	}
}

func stripHashCommentOutsideQuotes(line string) string {
	var quote byte
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if ch == '#' {
			return line[:i]
		}
	}
	return line
}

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
// X.509 certificates, public-key algorithms, TLS protocols, and detected cryptographic libraries
// (openssl, boringssl, libressl, bouncycastle/bcprov, gnutls, nss, libsodium, cryptography, libcrypto, libssl).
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
		qStatus = ClassifyQuantumStatus(c.PublicKeyAlgo, c.KeySizeBits, c.SignatureAlgo, c.WeakAlgo, c.TLSVersion)
	}
	pubKeyRef := addCBOMAlgorithm(col, c)
	col.add(buildCBOMCertComponent(c, qStatus, pubKeyRef))
	if protoComp, ok := buildCBOMProtocolComponent(c); ok {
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

func buildCBOMProtocolComponent(c model.TLSCertInfo) (model.CycloneDXComponent, bool) {
	if strings.TrimSpace(c.TLSVersion) == "" {
		return model.CycloneDXComponent{}, false
	}
	protoVer := normalizeTLSProtoVersion(c.TLSVersion)
	var suites []model.CycloneDXCipherSuite
	if strings.TrimSpace(c.CipherSuite) != "" {
		suites = []model.CycloneDXCipherSuite{{Name: c.CipherSuite}}
	}
	protoStatus := "quantum_vulnerable"
	if isWeakTLSVersion(c.TLSVersion) {
		protoStatus = "weak_classic"
	}
	protoRef := fmt.Sprintf("cbom:protocol:tls-%s:%d:%s", sanitizeCBOMRef(protoVer), c.Port, sanitizeCBOMRef(strings.ToLower(c.CipherSuite)))
	protoProps := []model.CycloneDXProperty{
		{Name: "karon:ecosystem", Value: "cbom"},
		{Name: "karon:scanner", Value: "karon-cbom"},
		{Name: "karon:cbom_asset_type", Value: "protocol"},
		{Name: "karon:quantum_status", Value: protoStatus},
	}
	if c.ServedDir != "" {
		protoProps = append(protoProps, model.CycloneDXProperty{Name: "karon:source_dir", Value: c.ServedDir})
	}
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

	// Precise matching for "cryptography" (Python cryptography package)
	if lowName == "cryptography" ||
		strings.HasPrefix(lowName, "python3-cryptography") ||
		strings.HasPrefix(lowName, "python-cryptography") ||
		strings.Contains(lowPURL, "/cryptography@") {
		return "cryptography", true
	}

	// Precise matching for Mozilla NSS (avoid matching unrelated words like "business" or "witness")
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
		// OpenSSL 3.5+ includes native FIPS 203/204/205 PQC (ML-KEM, ML-DSA, SLH-DSA)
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
	// Strip non-digit suffix from minor (e.g. "5-dev")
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
	case strings.Contains(u, "ML-KEM") || strings.Contains(u, "KYBER"):
		return "kem"
	case u == "RSA":
		return "pke"
	case u == "ECDSA" || u == "ED25519" || u == "DSA" ||
		strings.Contains(u, "ML-DSA") || strings.Contains(u, "SLH-DSA") ||
		strings.Contains(u, "DILITHIUM") || strings.Contains(u, "SPHINCS") || strings.Contains(u, "FALCON"):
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
