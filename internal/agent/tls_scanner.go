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
	"path/filepath"
	"regexp"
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
		443: true, 636: true, 853: true, 993: true, 995: true,
		2376: true, 2379: true, 2380: true,
		4443: true, 5443: true, 6443: true, 7443: true,
		8081: true, 8443: true, 8444: true, 9443: true, 9444: true,
		10250: true, 10443: true, 15008: true, 15443: true,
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
	return CollectTLSCertsWithOptions(procs, TLSProbeOptions{
		EnableLoopbackProbe: enableLoopbackProbe,
		EnableEastWestProbe: enableLoopbackProbe,
	})
}

// CollectTLSCertsWithOptions inspects X.509 certificates passively and performs bounded active TLS
// handshakes on local listeners and internal east-west hops according to opts.
func CollectTLSCertsWithOptions(procs []model.ProcessInfo, opts TLSProbeOptions) []model.TLSCertInfo {
	opts = normalizeTLSProbeOptions(opts)
	var certs []model.TLSCertInfo
	seen := map[string]bool{}

	addCert := func(c model.TLSCertInfo) {
		key := fmt.Sprintf("%s|%d|%s|%s|%s", c.SubjectCN, c.Port, c.NotAfter, c.ServedDir, c.HopScope)
		if seen[key] {
			return
		}
		seen[key] = true
		certs = append(certs, c)
	}

	collectPassiveTLSCerts(procs, opts.Now, addCert)
	collectActiveTLSProbes(procs, opts, addCert)
	return certs
}

func collectPassiveTLSCerts(procs []model.ProcessInfo, now time.Time, addCert func(model.TLSCertInfo)) {
	for _, p := range procs {
		if p.Runtime == "nginx" || p.Runtime == "apache" {
			collectWebServerConfigCerts(p, now, addCert)
		}
		if p.ServedDir != "" && dirExists(p.ServedDir) {
			collectServedDirPEMCerts(p, now, addCert)
		}
	}
}

func collectWebServerConfigCerts(p model.ProcessInfo, now time.Time, addCert func(model.TLSCertInfo)) {
	for _, cfg := range findWebServerTLSConfigs(p.Runtime, p.Cmdline) {
		ci, ok := ParsePEMCertFile(cfg.CertPath, p.Runtime+"-config", 443, p.Name, p.ServedDir, now)
		if !ok {
			continue
		}
		if cfg.TLSVersion != "" {
			ci.TLSVersion = cfg.TLSVersion
		}
		if cfg.CipherSuite != "" {
			ci.CipherSuite = cfg.CipherSuite
		}
		ci.QuantumStatus = ClassifyTLSQuantumStatus(ci)
		addCert(ci)
	}
}

func collectServedDirPEMCerts(p model.ProcessInfo, now time.Time, addCert func(model.TLSCertInfo)) {
	found := 0
	for _, pattern := range []string{"*.crt", "*.pem", "certs/*.crt", "certs/*.pem", "ssl/*.crt", "ssl/*.pem"} {
		matches, _ := filepath.Glob(filepath.Join(p.ServedDir, pattern))
		for _, m := range matches {
			if found >= 3 {
				return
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
// negotiated TLS protocol version, cipher suite, CurveID/hybrid PQC group, and trust-anchor chain status.
func ProbeLocalTLSPort(host string, port uint32, procName, servedDir string, now time.Time) (model.TLSCertInfo, bool) {
	return ProbeTLSEndpoint(host, port, procName, servedDir, "local_listener", TLSProbeOptions{
		Timeout: 800 * time.Millisecond,
		Now:     now,
	})
}

func buildTLSCertInfoFromState(state tls.ConnectionState, port uint32, procName, servedDir string, now time.Time) (model.TLSCertInfo, bool) {
	return buildTLSCertInfoFromStateWithOpts(state, "127.0.0.1", port, procName, servedDir, "local_listener", TLSProbeOptions{
		Now: now,
	})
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
	for _, tok := range []string{"ML-KEM", "MLKEM", "ML-DSA", "SLH-DSA", "KYBER", "DILITHIUM", "SPHINCS", "FALCON"} {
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
