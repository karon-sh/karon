package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

const (
	defaultTLSProbeTimeout = 1500 * time.Millisecond
	maxTLSProbeTimeout     = 1500 * time.Millisecond
	defaultMaxTLSEndpoints = 32

	// NamedGroup IANA IDs for hybrid/pure ML-KEM groups (compatible across Go 1.24-1.27+).
	curveSecP256r1MLKEM768  tls.CurveID = 0x11eb
	curveSecP384r1MLKEM1024 tls.CurveID = 0x11ed
	curveMLKEM1024          tls.CurveID = 0x0202
)

var (
	imdsIPv4           = net.ParseIP("169.254.169.254")
	imdsIPv6           = net.ParseIP("fd00:ec2::254")
	systemCertPoolOnce sync.Once
	systemCertPoolVal  *x509.CertPool
)

func defaultSystemCertPool() *x509.CertPool {
	systemCertPoolOnce.Do(func() {
		if pool, err := x509.SystemCertPool(); err == nil && pool != nil {
			systemCertPoolVal = pool
		}
	})
	return systemCertPoolVal
}

// TLSProbeOptions configures read-only active TLS handshake, chain verification, east-west hop, and fallback probes.
type TLSProbeOptions struct {
	EnableLoopbackProbe bool
	EnableEastWestProbe bool
	ProbeFallback       bool
	Timeout             time.Duration
	MaxEndpoints        int
	RootCAs             *x509.CertPool
	ServerName          string
	Now                 time.Time
}

func normalizeTLSProbeOptions(opts TLSProbeOptions) TLSProbeOptions {
	if opts.Timeout <= 0 || opts.Timeout > maxTLSProbeTimeout {
		opts.Timeout = defaultTLSProbeTimeout
	}
	if opts.MaxEndpoints <= 0 {
		opts.MaxEndpoints = defaultMaxTLSEndpoints
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	}
	return opts
}

func preferredProbeCurves() []tls.CurveID {
	return []tls.CurveID{
		tls.X25519MLKEM768,
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
		tls.CurveP521,
	}
}

// formatCurveID converts a negotiated tls.CurveID into a canonical group name and whether it is hybrid/PQC.
func formatCurveID(id tls.CurveID) (string, bool) {
	switch id {
	case 0:
		return "", false
	case tls.X25519MLKEM768:
		return "X25519MLKEM768", true
	case curveSecP256r1MLKEM768:
		return "SecP256r1MLKEM768", true
	case curveSecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024", true
	case curveMLKEM1024:
		return "MLKEM1024", true
	case tls.X25519:
		return "X25519", false
	case tls.CurveP256:
		return "P-256", false
	case tls.CurveP384:
		return "P-384", false
	case tls.CurveP521:
		return "P-521", false
	default:
		name := id.String()
		upper := strings.ToUpper(name)
		isPQC := strings.Contains(upper, "MLKEM") || strings.Contains(upper, "ML-KEM") || strings.Contains(upper, "KYBER")
		return name, isPQC
	}
}

// ClassifyTLSQuantumStatus classifies an observed TLS endpoint using leaf key, signature, protocol,
// negotiated hybrid PQC key exchange, and opt-in legacy fallback proof.
func ClassifyTLSQuantumStatus(c model.TLSCertInfo) string {
	upperPub := strings.ToUpper(strings.TrimSpace(c.PublicKeyAlgo))
	upperSig := strings.ToUpper(strings.TrimSpace(c.SignatureAlgo))
	upperKex := strings.ToUpper(strings.TrimSpace(c.KeyExchangeGroup))

	if c.WeakAlgo || isWeakSigAlgo(upperSig) || isWeakTLSVersion(c.TLSVersion) || c.LegacyTLSFallback {
		return "weak_classic"
	}
	if upperPub == "DSA" || (upperPub == "RSA" && c.KeySizeBits > 0 && c.KeySizeBits < 2048) {
		return "weak_classic"
	}
	if isPQCAlgorithm(upperPub) || isPQCAlgorithm(upperSig) || c.HybridPQC || isPQCAlgorithm(upperKex) {
		return "quantum_safe"
	}
	return "quantum_vulnerable"
}

// IsBlockedTLSTarget reports whether host is a cloud metadata (IMDS), link-local, or invalid probe destination.
func IsBlockedTLSTarget(host string) bool {
	h := strings.Trim(strings.TrimSpace(strings.ToLower(host)), "[]")
	if h == "" {
		return true
	}
	switch h {
	case "metadata.google.internal", "metadata.goog", "metadata", "instance-data":
		return true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	return isBlockedTLSIP(ip)
}

func isBlockedTLSIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.Equal(imdsIPv4) || ip.Equal(imdsIPv6) {
		return true
	}
	return ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

// isAllowedEastWestTarget restricts east-west probes to loopback or private internal hops while blocking IMDS.
func isAllowedEastWestTarget(host string) bool {
	h := strings.Trim(strings.TrimSpace(strings.ToLower(host)), "[]")
	if IsBlockedTLSTarget(h) {
		return false
	}
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate()
	}
	for _, suffix := range []string{".internal", ".local", ".svc", ".cluster.local"} {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	return false
}

func resolveSafeDialTarget(host, hopScope string, timeout time.Duration) (dialIP string, ok bool) {
	clean := strings.Trim(strings.TrimSpace(host), "[]")
	if IsBlockedTLSTarget(clean) {
		return "", false
	}
	if hopScope == "east_west_hop" && !isAllowedEastWestTarget(clean) {
		return "", false
	}
	if strings.EqualFold(clean, "localhost") {
		return "127.0.0.1", true
	}
	if ip := net.ParseIP(clean); ip != nil {
		if isBlockedTLSIP(ip) {
			return "", false
		}
		if hopScope == "east_west_hop" && !ip.IsLoopback() && !ip.IsPrivate() {
			return "", false
		}
		return ip.String(), true
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, clean)
	if err != nil || len(addrs) == 0 {
		return "", false
	}
	for _, a := range addrs {
		if isBlockedTLSIP(a.IP) {
			return "", false
		}
		if hopScope == "east_west_hop" && !a.IP.IsLoopback() && !a.IP.IsPrivate() {
			continue
		}
		return a.IP.String(), true
	}
	return "", false
}

// ProbeTLSEndpoint performs a bounded, read-only TLS handshake against a local listener or internal east-west hop,
// capturing negotiated TLS version, cipher suite, CurveID/hybrid PQC group, trust-anchor chain verification, and
// optional legacy/classical fallback status.
func ProbeTLSEndpoint(host string, port uint32, procName, servedDir, hopScope string, opts TLSProbeOptions) (model.TLSCertInfo, bool) {
	if port == 0 {
		return model.TLSCertInfo{}, false
	}
	opts = normalizeTLSProbeOptions(opts)
	if hopScope == "" {
		hopScope = "local_listener"
	}

	dialIP, ok := resolveSafeDialTarget(host, hopScope, opts.Timeout)
	if !ok {
		return model.TLSCertInfo{}, false
	}

	serverName := strings.TrimSpace(opts.ServerName)
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	if serverName == "" && cleanHost != "" && net.ParseIP(cleanHost) == nil {
		serverName = cleanHost
	}

	addr := net.JoinHostPort(dialIP, strconv.FormatUint(uint64(port), 10))
	dialer := &net.Dialer{Timeout: opts.Timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true, // Always observe self-signed/internal certs; chain verified explicitly below
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS10,
		CurvePreferences:   preferredProbeCurves(),
	})
	if err != nil {
		return model.TLSCertInfo{}, false
	}
	_ = conn.SetDeadline(time.Now().Add(opts.Timeout))
	state := conn.ConnectionState()
	_ = conn.Close()

	ci, ok := buildTLSCertInfoFromStateWithOpts(state, cleanHost, port, procName, servedDir, hopScope, opts)
	if !ok {
		return model.TLSCertInfo{}, false
	}
	if opts.ProbeFallback {
		probeTLSFallbacks(addr, serverName, &ci, opts.Timeout)
		ci.QuantumStatus = ClassifyTLSQuantumStatus(ci)
	}
	return ci, true
}

func buildTLSCertInfoFromStateWithOpts(
	state tls.ConnectionState,
	host string,
	port uint32,
	procName, servedDir, hopScope string,
	opts TLSProbeOptions,
) (model.TLSCertInfo, bool) {
	if len(state.PeerCertificates) == 0 {
		return model.TLSCertInfo{}, false
	}
	opts = normalizeTLSProbeOptions(opts)
	source := "loopback-tls"
	if hopScope == "east_west_hop" {
		source = "east-west-tls"
	} else if hopScope == "" {
		hopScope = "local_listener"
	}

	ci := buildTLSCertInfo(state.PeerCertificates[0], port, source, procName, servedDir, opts.Now)
	ci.TLSVersion = tls.VersionName(state.Version)
	ci.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	ci.KeyExchangeGroup, ci.HybridPQC = formatCurveID(state.CurveID)
	ci.HopScope = hopScope
	if hopScope == "east_west_hop" && host != "" {
		ci.TargetHost = host
	}

	verifyDNS := resolveVerifyDNSName(state.PeerCertificates[0], host, opts.ServerName)
	ci.ChainVerified, ci.ChainLength, ci.ChainError = verifyPeerCertChain(state.PeerCertificates, verifyDNS, opts.RootCAs, opts.Now)
	ci.QuantumStatus = ClassifyTLSQuantumStatus(ci)
	return ci, true
}

func resolveVerifyDNSName(leaf *x509.Certificate, host, serverName string) string {
	if s := strings.TrimSpace(serverName); s != "" {
		return s
	}
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if h == "" {
		return ""
	}
	if net.ParseIP(h) == nil {
		return h
	}
	if leaf != nil && len(leaf.IPAddresses) > 0 {
		return h
	}
	return ""
}

func verifyPeerCertChain(certs []*x509.Certificate, dnsName string, roots *x509.CertPool, now time.Time) (bool, int, string) {
	if len(certs) == 0 {
		return false, 0, "no_certificates"
	}
	intermediates := x509.NewCertPool()
	for _, ic := range certs[1:] {
		if ic != nil {
			intermediates.AddCert(ic)
		}
	}
	effectiveRoots := roots
	if effectiveRoots == nil {
		effectiveRoots = defaultSystemCertPool()
	}
	verifyOpts := x509.VerifyOptions{
		DNSName:       dnsName,
		Intermediates: intermediates,
		Roots:         effectiveRoots,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if _, err := certs[0].Verify(verifyOpts); err != nil {
		return false, len(certs), classifyChainVerifyError(certs[0], err, now)
	}
	return true, len(certs), ""
}

func classifyChainVerifyError(leaf *x509.Certificate, err error, now time.Time) string {
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		return "hostname_mismatch"
	}
	var invErr x509.CertificateInvalidError
	if errors.As(err, &invErr) {
		if invErr.Reason == x509.Expired {
			if leaf != nil && now.Before(leaf.NotBefore) {
				return "not_yet_valid"
			}
			return "expired"
		}
		return "invalid_chain"
	}
	var unkErr x509.UnknownAuthorityError
	if errors.As(err, &unkErr) {
		if leaf != nil && isSelfSignedCert(leaf) {
			return "self_signed"
		}
		return "unknown_authority"
	}
	if leaf != nil && now.After(leaf.NotAfter) {
		return "expired"
	}
	return "invalid_chain"
}

func isSelfSignedCert(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	subj := strings.TrimSpace(cert.Subject.String())
	return subj != "" && cert.Issuer.String() == cert.Subject.String()
}

func probeTLSFallbacks(addr, serverName string, ci *model.TLSCertInfo, timeout time.Duration) {
	if ver, ok := probeLegacyTLSHandshake(addr, serverName, timeout); ok {
		ci.LegacyTLSFallback = true
		ci.LegacyTLSVersion = ver
	}
	if ci.HybridPQC && probeClassicalFallbackHandshake(addr, serverName, timeout) {
		ci.ClassicalFallbackAllowed = true
	}
}

func probeLegacyTLSHandshake(addr, serverName string, timeout time.Duration) (string, bool) {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS11,
		CipherSuites:       allLegacyProbeCipherSuites(),
	})
	if err != nil {
		return "", false
	}
	st := conn.ConnectionState()
	_ = conn.Close()
	if st.Version == tls.VersionTLS10 || st.Version == tls.VersionTLS11 {
		return tls.VersionName(st.Version), true
	}
	return "", false
}

func probeClassicalFallbackHandshake(addr, serverName string, timeout time.Duration) bool {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
	})
	if err != nil {
		return false
	}
	st := conn.ConnectionState()
	_ = conn.Close()
	_, isPQC := formatCurveID(st.CurveID)
	return !isPQC
}

func allLegacyProbeCipherSuites() []uint16 {
	var ids []uint16
	for _, cs := range tls.CipherSuites() {
		ids = append(ids, cs.ID)
	}
	for _, cs := range tls.InsecureCipherSuites() {
		ids = append(ids, cs.ID)
	}
	return ids
}

func processIndicatesTLS(p model.ProcessInfo) bool {
	lower := strings.ToLower(p.Cmdline)
	for _, tok := range []string{"--tls", "--https", "--ssl", "--cert", "ssl_certificate", "tls-cert", "https://"} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func isTLSProtocolHint(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "https", "tls", "ftps", "ldaps", "imaps", "pop3s", "smtps", "grpcs":
		return true
	default:
		return false
	}
}

func localDialHostForPort(p model.ProcessInfo, port uint32) string {
	portSuffix := ":" + strconv.FormatUint(uint64(port), 10)
	for _, b := range p.ListeningBindings {
		if !strings.HasSuffix(b, portSuffix) {
			continue
		}
		host, _, err := net.SplitHostPort(b)
		if err != nil {
			continue
		}
		clean := strings.Trim(strings.TrimSpace(host), "[]")
		if clean == "" || clean == "0.0.0.0" || clean == "::" || clean == "*" {
			return "127.0.0.1"
		}
		if ip := net.ParseIP(clean); ip != nil && !isBlockedTLSIP(ip) {
			return clean
		}
	}
	return "127.0.0.1"
}

func collectActiveTLSProbes(procs []model.ProcessInfo, opts TLSProbeOptions, addCert func(model.TLSCertInfo)) {
	if !opts.EnableLoopbackProbe && !opts.EnableEastWestProbe {
		return
	}
	probedTargets := map[string]bool{}
	probeCount := 0

	if opts.EnableLoopbackProbe {
		probeCount = probeLocalProcessListeners(procs, opts, probedTargets, probeCount, addCert)
	}
	if opts.EnableEastWestProbe && probeCount < opts.MaxEndpoints {
		probeEastWestServiceHops(procs, opts, probedTargets, probeCount, addCert)
	}
}

func probeLocalProcessListeners(
	procs []model.ProcessInfo,
	opts TLSProbeOptions,
	probedTargets map[string]bool,
	probeCount int,
	addCert func(model.TLSCertInfo),
) int {
	for _, p := range procs {
		if probeCount >= opts.MaxEndpoints {
			break
		}
		tlsHint := processIndicatesTLS(p)
		for _, port := range p.ListeningPorts {
			if probeCount >= opts.MaxEndpoints {
				break
			}
			if !commonTLSPorts[port] && !tlsHint {
				continue
			}
			host := localDialHostForPort(p, port)
			key := host + ":" + strconv.FormatUint(uint64(port), 10)
			if probedTargets[key] {
				continue
			}
			probedTargets[key] = true
			probeCount++
			if ci, ok := ProbeTLSEndpoint(host, port, p.Name, p.ServedDir, "local_listener", opts); ok {
				addCert(ci)
			}
		}
	}
	return probeCount
}

func probeEastWestServiceHops(
	procs []model.ProcessInfo,
	opts TLSProbeOptions,
	probedTargets map[string]bool,
	probeCount int,
	addCert func(model.TLSCertInfo),
) int {
	for _, p := range procs {
		if probeCount >= opts.MaxEndpoints {
			break
		}
		for _, oc := range p.OutboundConns {
			if probeCount >= opts.MaxEndpoints {
				break
			}
			if oc.RemotePort == 0 || (!isTLSProtocolHint(oc.Protocol) && !commonTLSPorts[oc.RemotePort]) {
				continue
			}
			target := strings.TrimSpace(firstStr(oc.RemoteIP, oc.RemoteHost))
			if !isAllowedEastWestTarget(target) {
				continue
			}
			key := target + ":" + strconv.FormatUint(uint64(oc.RemotePort), 10)
			if probedTargets[key] {
				continue
			}
			probedTargets[key] = true
			probeCount++
			hopOpts := opts
			if hopOpts.ServerName == "" && oc.RemoteHost != "" && net.ParseIP(oc.RemoteHost) == nil {
				hopOpts.ServerName = oc.RemoteHost
			}
			if ci, ok := ProbeTLSEndpoint(target, oc.RemotePort, p.Name, p.ServedDir, "east_west_hop", hopOpts); ok {
				addCert(ci)
			}
		}
	}
	return probeCount
}
