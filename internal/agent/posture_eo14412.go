package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

const (
	maxEO14412ConfigBytes  int64 = 256 << 10 // 256 KiB cap per config file
	maxEO14412DHParamBytes int64 = 64 << 10  // 64 KiB cap per DH PEM file
	maxEO14412PubKeyBytes  int64 = 16 << 10  // 16 KiB cap per SSH .pub host key
	maxEO14412ConfigFiles        = 64        // max files opened per EO 14412 category
	maxEO14412IncludeDepth       = 2         // max include nesting depth
	maxEO14412SSHPubFiles        = 16        // max SSH .pub host keys inspected
)

// sshdCryptoDirectives holds allowlisted EO 14412 cryptographic directives from
// sshd_config, included drop-ins, and sshd -o CLI overrides.
type sshdCryptoDirectives struct {
	KexAlgorithms            []sshdDirectiveVal
	HostKeyAlgorithms        []sshdDirectiveVal
	PubkeyAcceptedAlgorithms []sshdDirectiveVal
	CASignatureAlgorithms    []sshdDirectiveVal
	HostKeys                 []sshdDirectiveVal
}

func applySSHDCryptoDirective(dst *sshdCryptoDirectives, sourcePath, key, val string, fromCLI bool) bool {
	tokens := splitWindowsArgs(val)
	if len(tokens) == 0 {
		return false
	}
	firstVal := tokens[0]
	keyLower := strings.ToLower(key)
	makeEntry := func(canonical string) sshdDirectiveVal {
		src := sourcePath
		if fromCLI {
			src = fmt.Sprintf("sshd -o %s=%s", canonical, firstVal)
		}
		return sshdDirectiveVal{Value: firstVal, Keyword: canonical, Source: src}
	}

	switch keyLower {
	case "kexalgorithms":
		dst.KexAlgorithms = append(dst.KexAlgorithms, makeEntry("KexAlgorithms"))
	case "hostkeyalgorithms":
		dst.HostKeyAlgorithms = append(dst.HostKeyAlgorithms, makeEntry("HostKeyAlgorithms"))
	case "pubkeyacceptedalgorithms":
		dst.PubkeyAcceptedAlgorithms = append(dst.PubkeyAcceptedAlgorithms, makeEntry("PubkeyAcceptedAlgorithms"))
	case "pubkeyacceptedkeytypes":
		dst.PubkeyAcceptedAlgorithms = append(dst.PubkeyAcceptedAlgorithms, makeEntry("PubkeyAcceptedKeyTypes"))
	case "casignaturealgorithms":
		dst.CASignatureAlgorithms = append(dst.CASignatureAlgorithms, makeEntry("CASignatureAlgorithms"))
	case "hostkey":
		dst.HostKeys = append(dst.HostKeys, makeEntry("HostKey"))
	default:
		return false
	}
	return true
}

func mergeSSHDCrypto(cli, file sshdCryptoDirectives) sshdCryptoDirectives {
	return sshdCryptoDirectives{
		KexAlgorithms:            mergeSSHDDirectiveSlice(cli.KexAlgorithms, file.KexAlgorithms),
		HostKeyAlgorithms:        mergeSSHDDirectiveSlice(cli.HostKeyAlgorithms, file.HostKeyAlgorithms),
		PubkeyAcceptedAlgorithms: mergeSSHDDirectiveSlice(cli.PubkeyAcceptedAlgorithms, file.PubkeyAcceptedAlgorithms),
		CASignatureAlgorithms:    mergeSSHDDirectiveSlice(cli.CASignatureAlgorithms, file.CASignatureAlgorithms),
		HostKeys:                 append(append([]sshdDirectiveVal(nil), cli.HostKeys...), file.HostKeys...),
	}
}

func mergeSSHDDirectiveSlice(cli, file []sshdDirectiveVal) []sshdDirectiveVal {
	if len(cli) == 0 {
		return file
	}
	for _, d := range cli {
		if !isSSHDAlgoModifier(d.Value) {
			// A full CLI assignment overrides file directives under OpenSSH semantics.
			return append([]sshdDirectiveVal(nil), cli...)
		}
	}
	out := make([]sshdDirectiveVal, 0, len(cli)+len(file))
	out = append(out, cli...)
	out = append(out, file...)
	return out
}

func isSSHDAlgoModifier(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return false
	}
	return trimmed[0] == '+' || trimmed[0] == '-' || trimmed[0] == '^'
}

// evalSSHDAlgoList evaluates OpenSSH algorithm directives respecting leading
// '+'/'-'/'^' modifiers and first-full-assignment-wins semantics.
func evalSSHDAlgoList(directives []sshdDirectiveVal) (map[string]bool, map[string]string) {
	enabled := make(map[string]bool)
	excluded := make(map[string]bool)
	sources := make(map[string]string)
	baseSet := false

	for _, d := range directives {
		raw := strings.TrimSpace(d.Value)
		if raw == "" {
			continue
		}
		prefix := raw[0]
		listStr := raw
		if prefix == '+' || prefix == '-' || prefix == '^' {
			listStr = raw[1:]
		} else {
			if baseSet {
				continue
			}
			baseSet = true
		}
		applySSHDAlgoTokens(prefix, listStr, d.Source, enabled, excluded, sources)
	}
	return enabled, sources
}

func applySSHDAlgoTokens(prefix byte, listStr, source string, enabled, excluded map[string]bool, sources map[string]string) {
	for _, part := range strings.Split(listStr, ",") {
		alg := strings.ToLower(strings.TrimSpace(part))
		if alg == "" {
			continue
		}
		if prefix == '-' {
			excluded[alg] = true
			delete(enabled, alg)
			continue
		}
		if excluded[alg] {
			continue
		}
		enabled[alg] = true
		if sources[alg] == "" {
			sources[alg] = source
		}
	}
}

// --- Host & Process EO 14412 Orchestration ---

func resolveEO14412EtcRoot(opts DeepHardeningOptions) string {
	if clean := strings.TrimSpace(opts.HostEtc); clean != "" {
		return clean
	}
	if env := strings.TrimSpace(os.Getenv("KARON_HOST_ETC")); env != "" {
		return env
	}
	if runtime.GOOS == "linux" {
		return "/etc"
	}
	return ""
}

func (s *deepHardeningSweep) auditEO14412HostAndProcesses(procs []model.ProcessInfo, sawSSHD bool) {
	etcRoot := resolveEO14412EtcRoot(s.opts)

	// When HostEtc is explicitly configured (e.g. offline audit or host mount) and
	// no sshd process was present in procs, passively audit <HostEtc>/ssh configs & .pub keys.
	if !sawSSHD && strings.TrimSpace(s.opts.HostEtc) != "" {
		s.auditPassiveHostSSH(s.opts.HostEtc)
	}

	s.auditEO14412IPsec(procs, etcRoot)
	s.auditEO14412TLSDH(procs, etcRoot)
}

func (s *deepHardeningSweep) auditPassiveHostSSH(hostEtc string) {
	sshDir := filepath.Join(hostEtc, "ssh")
	cfgPath := filepath.Join(sshDir, "sshd_config")
	fileCfg := parseSSHDConfig(cfgPath)
	hostProc := model.ProcessInfo{Name: "sshd", Runtime: "sshd"}
	s.auditSSHDEO14412(hostProc, cfgPath, fileCfg)
}

// --- Passive EO 14412 SSH Cryptographic Audits ---

var sshDeprecatedDHKex = []string{
	"diffie-hellman-group1-sha1",
	"diffie-hellman-group14-sha1",
	"diffie-hellman-group-exchange-sha1",
	"diffie-hellman-group1-sha256",
}

var sshHybridPQCKex = []string{
	"mlkem768x25519-sha256",
	"sntrup761x25519-sha512",
	"sntrup761x25519-sha512@openssh.com",
}

var sshAcceleratedECCKex = []string{
	"curve25519-sha256",
	"curve25519-sha256@libssh.org",
	"ecdh-sha2-nistp256",
}

var sshAcceleratedECCKeyAlgs = []string{
	"ecdsa-sha2-nistp256",
	"ssh-ed25519",
}

func (s *deepHardeningSweep) auditSSHDEO14412(p model.ProcessInfo, cfgPath string, eff sshdEffectiveConfig) {
	kexEnabled, kexSources := evalSSHDAlgoList(eff.Crypto.KexAlgorithms)
	hostKeyAlgs, hostKeySources := evalSSHDAlgoList(eff.Crypto.HostKeyAlgorithms)
	pubkeyAlgs, pubkeySources := evalSSHDAlgoList(eff.Crypto.PubkeyAcceptedAlgorithms)
	caAlgs, caSources := evalSSHDAlgoList(eff.Crypto.CASignatureAlgorithms)

	sshDir := resolveSSHDirForEO14412(cfgPath, s.opts)
	pubAudit := scanSSHHostPubKeys(sshDir, eff.Crypto.HostKeys)

	s.emitEO14412SSHDSA(p, cfgPath, hostKeyAlgs, hostKeySources, pubkeyAlgs, pubkeySources, caAlgs, caSources, pubAudit)
	s.emitEO14412SSHDeprecatedDH(p, cfgPath, kexEnabled, kexSources)
	s.emitEO14412SSHAcceleratedECC(p, cfgPath, kexEnabled, kexSources, hostKeyAlgs, hostKeySources, pubkeyAlgs, pubkeySources, pubAudit)
}

func resolveSSHDirForEO14412(cfgPath string, opts DeepHardeningOptions) string {
	if cfgPath != "" {
		return filepath.Dir(cfgPath)
	}
	if etcRoot := resolveEO14412EtcRoot(opts); etcRoot != "" {
		return filepath.Join(etcRoot, "ssh")
	}
	return ""
}

type sshPubKeyAudit struct {
	DSAHits            []string // source paths (config or .pub file)
	AcceleratedECCHits []string // "<keyType> (<pubPath>)"
	FirstECCSource     string
}

func scanSSHHostPubKeys(sshDir string, hostKeyDirectives []sshdDirectiveVal) sshPubKeyAudit {
	var res sshPubKeyAudit
	seenPub := make(map[string]bool)

	for _, hk := range hostKeyDirectives {
		rawTarget := strings.TrimSpace(hk.Value)
		if rawTarget == "" {
			continue
		}
		baseLower := strings.ToLower(crossPlatformBase(rawTarget))
		if strings.Contains(baseLower, "dsa_key") || strings.Contains(baseLower, "host_dsa") {
			res.DSAHits = append(res.DSAHits, firstStr(hk.Source, rawTarget))
		}
		// Never open private key path; only inspect the corresponding .pub file.
		pubCandidate := rawTarget
		if !strings.HasSuffix(strings.ToLower(pubCandidate), ".pub") {
			pubCandidate += ".pub"
		}
		if !filepath.IsAbs(pubCandidate) && sshDir != "" {
			pubCandidate = filepath.Join(sshDir, pubCandidate)
		}
		inspectSSHPubKeyFile(pubCandidate, seenPub, &res)
	}

	if sshDir == "" {
		return res
	}
	matches, err := filepath.Glob(filepath.Join(sshDir, "ssh_host_*_key.pub"))
	if err != nil || len(matches) == 0 {
		return res
	}
	sort.Strings(matches)
	count := 0
	for _, m := range matches {
		if count >= maxEO14412SSHPubFiles {
			break
		}
		inspectSSHPubKeyFile(m, seenPub, &res)
		count++
	}
	return res
}

func inspectSSHPubKeyFile(pubPath string, seen map[string]bool, res *sshPubKeyAudit) {
	clean := filepath.Clean(pubPath)
	if seen[clean] {
		return
	}
	baseLower := strings.ToLower(filepath.Base(clean))
	if !strings.HasSuffix(baseLower, ".pub") {
		return
	}
	seen[clean] = true

	data, err := readDeepHardeningFile(clean, maxEO14412PubKeyBytes)
	if err != nil {
		return
	}
	keyType := extractSSHPubKeyType(data)
	switch {
	case keyType == "ssh-dss" || keyType == "ssh-dss-cert-v01@openssh.com" || baseLower == "ssh_host_dsa_key.pub":
		res.DSAHits = append(res.DSAHits, clean)
	case keyType == "ssh-ed25519" || keyType == "ecdsa-sha2-nistp256":
		res.AcceleratedECCHits = append(res.AcceleratedECCHits, fmt.Sprintf("%s (%s)", keyType, clean))
		if res.FirstECCSource == "" {
			res.FirstECCSource = clean
		}
	}
}

func extractSSHPubKeyType(data []byte) string {
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) > 0 {
			return strings.ToLower(fields[0])
		}
	}
	return ""
}

func (s *deepHardeningSweep) emitEO14412SSHDSA(
	p model.ProcessInfo,
	cfgPath string,
	hostKeyAlgs map[string]bool,
	hostKeySources map[string]string,
	pubkeyAlgs map[string]bool,
	pubkeySources map[string]string,
	caAlgs map[string]bool,
	caSources map[string]string,
	pubAudit sshPubKeyAudit,
) {
	var reasons []string
	primarySrc := ""

	checkDSA := func(algs map[string]bool, srcs map[string]string, label string) {
		for _, alg := range []string{"ssh-dss", "ssh-dss-cert-v01@openssh.com"} {
			if algs[alg] {
				src := firstStr(srcs[alg], cfgPath)
				reasons = append(reasons, fmt.Sprintf("%s enables %s (%s)", label, alg, src))
				if primarySrc == "" {
					primarySrc = src
				}
			}
		}
	}
	checkDSA(hostKeyAlgs, hostKeySources, "HostKeyAlgorithms")
	checkDSA(pubkeyAlgs, pubkeySources, "PubkeyAcceptedAlgorithms")
	checkDSA(caAlgs, caSources, "CASignatureAlgorithms")

	for _, hit := range pubAudit.DSAHits {
		reasons = append(reasons, fmt.Sprintf("DSA host key present (%s)", hit))
		if primarySrc == "" {
			primarySrc = hit
		}
	}
	if len(reasons) == 0 {
		return
	}

	s.addEO14412Finding(model.SecurityFinding{
		CheckID:     "eo14412-ssh-dsa",
		Severity:    "CRITICAL",
		Title:       "EO 14412 Tier 1: OpenSSH enables deprecated DSA (ssh-dss) keys or signatures",
		Detail:      fmt.Sprintf("%s exposes deprecated DSA cryptography: %s.", eo14412SubjectLabel(p), strings.Join(reasons, "; ")),
		Remediation: "Remove ssh-dss from HostKeyAlgorithms, PubkeyAcceptedAlgorithms, and CASignatureAlgorithms, delete /etc/ssh/ssh_host_dsa_key*, and reload sshd.",
		PID:         p.PID,
		ProcessName: p.Name,
		AppName:     p.AppName,
		ServedDir:   p.ServedDir,
	}, firstStr(primarySrc, cfgPath))
}

func (s *deepHardeningSweep) emitEO14412SSHDeprecatedDH(
	p model.ProcessInfo,
	cfgPath string,
	kexEnabled map[string]bool,
	kexSources map[string]string,
) {
	var matched []string
	primarySrc := ""
	for _, alg := range sshDeprecatedDHKex {
		if kexEnabled[alg] {
			matched = append(matched, alg)
			if primarySrc == "" {
				primarySrc = firstStr(kexSources[alg], cfgPath)
			}
		}
	}
	if len(matched) == 0 {
		return
	}

	s.addEO14412Finding(model.SecurityFinding{
		CheckID:     "eo14412-ssh-deprecated-dh",
		Severity:    "CRITICAL",
		Title:       "EO 14412 Tier 1: OpenSSH enables deprecated Diffie-Hellman KEX algorithms",
		Detail:      fmt.Sprintf("%s KexAlgorithms in %s enables deprecated DH group(s): %s.", eo14412SubjectLabel(p), firstStr(primarySrc, cfgPath), strings.Join(matched, ", ")),
		Remediation: "Remove deprecated SHA-1 and small-prime DH KEX algorithms from KexAlgorithms and configure hybrid PQC (mlkem768x25519-sha256 or sntrup761x25519-sha512).",
		PID:         p.PID,
		ProcessName: p.Name,
		AppName:     p.AppName,
		ServedDir:   p.ServedDir,
	}, firstStr(primarySrc, cfgPath))
}

func (s *deepHardeningSweep) emitEO14412SSHAcceleratedECC(
	p model.ProcessInfo,
	cfgPath string,
	kexEnabled map[string]bool,
	kexSources map[string]string,
	hostKeyAlgs map[string]bool,
	hostKeySources map[string]string,
	pubkeyAlgs map[string]bool,
	pubkeySources map[string]string,
	pubAudit sshPubKeyAudit,
) {
	for _, pqc := range sshHybridPQCKex {
		if kexEnabled[pqc] {
			return
		}
	}

	var hits []string
	primarySrc := ""
	collectAlgs := func(candidates []string, enabled map[string]bool, srcs map[string]string) {
		for _, alg := range candidates {
			if enabled[alg] {
				hits = append(hits, alg)
				if primarySrc == "" {
					primarySrc = firstStr(srcs[alg], cfgPath)
				}
			}
		}
	}
	collectAlgs(sshAcceleratedECCKex, kexEnabled, kexSources)
	collectAlgs(sshAcceleratedECCKeyAlgs, hostKeyAlgs, hostKeySources)
	collectAlgs(sshAcceleratedECCKeyAlgs, pubkeyAlgs, pubkeySources)

	if len(pubAudit.AcceleratedECCHits) > 0 {
		hits = append(hits, pubAudit.AcceleratedECCHits...)
		if primarySrc == "" {
			primarySrc = pubAudit.FirstECCSource
		}
	}
	if len(hits) == 0 {
		return
	}

	s.addEO14412Finding(model.SecurityFinding{
		CheckID:     "eo14412-ssh-accelerated-ecc",
		Severity:    "HIGH",
		Title:       "EO 14412 Tier 2: OpenSSH uses P-256/Ed25519/Curve25519 without hybrid PQC KEX",
		Detail:      fmt.Sprintf("%s relies on accelerated-migration ECC (%s) without hybrid PQC KEX (mlkem768x25519-sha256 / sntrup761x25519-sha512) in %s.", eo14412SubjectLabel(p), strings.Join(hits, ", "), firstStr(primarySrc, cfgPath)),
		Remediation: "Upgrade OpenSSH and enable hybrid PQC KexAlgorithms (mlkem768x25519-sha256 or sntrup761x25519-sha512) or transition host keys to interim P-384/RSA >= 2048.",
		PID:         p.PID,
		ProcessName: p.Name,
		AppName:     p.AppName,
		ServedDir:   p.ServedDir,
	}, firstStr(primarySrc, cfgPath))
}

func eo14412SubjectLabel(p model.ProcessInfo) string {
	if p.PID > 0 {
		return fmt.Sprintf("PID %d (%s)", p.PID, firstStr(p.Name, "process"))
	}
	return fmt.Sprintf("Host %s configuration", firstStr(p.Name, "service"))
}
