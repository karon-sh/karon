package agent

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

// --- Passive nginx & HAProxy Weak DH Parameter Audits ---

// Exact SHA-256 digests of big-endian prime modulus p bytes for RFC 5114 groups 22, 23, and 24.
var rfc5114PrimeSHA256 = map[string]string{
	"44c55cfee5c075927cf682da5b681bdecbd5c3eb0784c14f5dce7610f0ef133d": "RFC 5114 Group 22 (1024-bit MODP, 160-bit subgroup)",
	"bfe545862ca102ad1eeddb5fbfa5bf855ac4995c56a8b408ce3fe099dce93a9d": "RFC 5114 Group 23 (2048-bit MODP, 224-bit subgroup)",
	"0b7835722cb619827610c2549fdda5587421686c4409a13865e76225522ddcc9": "RFC 5114 Group 24 (2048-bit MODP, 256-bit subgroup)",
}

type dhParamCheckResult struct {
	Weak   bool
	Bits   int
	Reason string
}

// inspectDHParamPEMData parses PEM DH PARAMETERS / X9.42 DH PARAMETERS using Go stdlib
// encoding/pem + encoding/asn1 + math/big without ever reading private key blocks.
func inspectDHParamPEMData(data []byte) dhParamCheckResult {
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return dhParamCheckResult{}
		}
		if block.Type != "DH PARAMETERS" && block.Type != "X9.42 DH PARAMETERS" {
			continue
		}
		p, ok := extractASN1DHPrime(block.Bytes)
		if !ok {
			continue
		}
		bits := p.BitLen()
		sum := sha256.Sum256(p.Bytes())
		if groupLabel, isRFC5114 := rfc5114PrimeSHA256[hex.EncodeToString(sum[:])]; isRFC5114 {
			return dhParamCheckResult{Weak: true, Bits: bits, Reason: groupLabel}
		}
		if bits < 2048 {
			return dhParamCheckResult{Weak: true, Bits: bits, Reason: fmt.Sprintf("%d-bit DH modulus (<2048 bits)", bits)}
		}
		return dhParamCheckResult{Weak: false, Bits: bits}
	}
}

func extractASN1DHPrime(der []byte) (*big.Int, bool) {
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(der, &seq); err != nil {
		return nil, false
	}
	if seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return nil, false
	}
	var p *big.Int
	if _, err := asn1.Unmarshal(seq.Bytes, &p); err != nil || p == nil || p.Sign() <= 0 {
		return nil, false
	}
	return p, true
}

func inspectDHParamPEMFile(path string) dhParamCheckResult {
	data, err := readDeepHardeningFile(path, maxEO14412DHParamBytes)
	if err != nil {
		return dhParamCheckResult{}
	}
	return inspectDHParamPEMData(data)
}

func (s *deepHardeningSweep) auditEO14412TLSDH(procs []model.ProcessInfo, etcRoot string) {
	s.auditEO14412Nginx(procs, etcRoot)
	s.auditEO14412HAProxy(procs, etcRoot)
}

func (s *deepHardeningSweep) auditEO14412Nginx(procs []model.ProcessInfo, etcRoot string) {
	nginxProc := model.ProcessInfo{Name: "nginx", Runtime: "nginx"}
	var roots []string
	for _, p := range procs {
		if !isWebProxyProcess(p, "nginx") {
			continue
		}
		if nginxProc.PID == 0 {
			nginxProc = p
		}
		if cfg := extractFlagPathArg(p.Cmdline, "-c"); cfg != "" {
			roots = append(roots, cfg)
		}
	}
	if etcRoot != "" {
		roots = append(roots, filepath.Join(etcRoot, "nginx", "nginx.conf"))
		addGlobMatches(filepath.Join(etcRoot, "nginx", "conf.d", "*.conf"), func(p string) { roots = append(roots, p) })
		addGlobMatches(filepath.Join(etcRoot, "nginx", "sites-enabled", "*"), func(p string) { roots = append(roots, p) })
	}

	walk := &eo14412ConfigWalk{visited: make(map[string]bool), active: make(map[string]bool)}
	nginxDir := ""
	if etcRoot != "" {
		nginxDir = filepath.Join(etcRoot, "nginx")
	}
	for _, r := range roots {
		if walk.filesRead >= maxEO14412ConfigFiles {
			break
		}
		s.scanNginxDHFile(nginxProc, r, nginxDir, 0, walk)
	}
}

func (s *deepHardeningSweep) scanNginxDHFile(p model.ProcessInfo, path, nginxDir string, depth int, walk *eo14412ConfigWalk) {
	if depth > maxEO14412IncludeDepth || walk.filesRead >= maxEO14412ConfigFiles {
		return
	}
	clean := filepath.Clean(path)
	if walk.visited[clean] || walk.active[clean] {
		return
	}
	data, err := readDeepHardeningFile(clean, maxEO14412ConfigBytes)
	if err != nil {
		return
	}
	walk.filesRead++
	walk.visited[clean] = true
	walk.active[clean] = true
	defer delete(walk.active, clean)

	cfgDir := filepath.Dir(clean)
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 4096), int(maxEO14412ConfigBytes))
	for sc.Scan() {
		line := strings.TrimSpace(stripUnquotedHashComment(sc.Text()))
		if line == "" {
			continue
		}
		s.inspectNginxDHLine(p, clean, cfgDir, nginxDir, line, depth, walk)
	}
}

func (s *deepHardeningSweep) inspectNginxDHLine(p model.ProcessInfo, clean, cfgDir, nginxDir, line string, depth int, walk *eo14412ConfigWalk) {
	key, val := parseSSHDDirective(line)
	val = strings.TrimSpace(strings.TrimRight(val, ";"))
	switch strings.ToLower(key) {
	case "ssl_dhparam":
		dhTarget := unquoteConfigToken(val)
		if dhTarget == "" {
			return
		}
		dhPath := resolveRelativeConfigPath(dhTarget, cfgDir, nginxDir)
		if res := inspectDHParamPEMFile(dhPath); res.Weak {
			s.emitTLSWeakDHFinding(p, clean, fmt.Sprintf("nginx ssl_dhparam %s uses weak DH parameters: %s", dhPath, res.Reason))
		}
	case "ssl_ciphers":
		if hit := findWeakDHCipherToken(unquoteConfigToken(val)); hit != "" {
			s.emitTLSWeakDHFinding(p, clean, fmt.Sprintf("nginx ssl_ciphers enables weak DH cipher token %q", hit))
		}
	case "include":
		if depth >= maxEO14412IncludeDepth {
			return
		}
		incTarget := unquoteConfigToken(val)
		if incTarget == "" {
			return
		}
		incPattern := resolveRelativeConfigPath(incTarget, cfgDir, nginxDir)
		matches, err := filepath.Glob(incPattern)
		if err != nil {
			return
		}
		sort.Strings(matches)
		for _, m := range matches {
			if walk.filesRead >= maxEO14412ConfigFiles {
				return
			}
			s.scanNginxDHFile(p, m, nginxDir, depth+1, walk)
		}
	}
}

func (s *deepHardeningSweep) auditEO14412HAProxy(procs []model.ProcessInfo, etcRoot string) {
	haProc := model.ProcessInfo{Name: "haproxy", Runtime: "haproxy"}
	var files []string
	seen := make(map[string]bool)
	add := func(p string) {
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		if !seen[clean] {
			seen[clean] = true
			files = append(files, clean)
		}
	}

	for _, p := range procs {
		if !isWebProxyProcess(p, "haproxy") {
			continue
		}
		if haProc.PID == 0 {
			haProc = p
		}
		if cfg := extractFlagPathArg(p.Cmdline, "-f"); cfg != "" {
			add(cfg)
		}
	}
	if etcRoot != "" {
		add(filepath.Join(etcRoot, "haproxy", "haproxy.cfg"))
		addGlobMatches(filepath.Join(etcRoot, "haproxy", "conf.d", "*.cfg"), add)
	}

	count := 0
	for _, cfgPath := range files {
		if count >= maxEO14412ConfigFiles {
			break
		}
		data, err := readDeepHardeningFile(cfgPath, maxEO14412ConfigBytes)
		if err != nil {
			continue
		}
		count++
		s.scanHAProxyDHConfig(haProc, cfgPath, data)
	}
}

func (s *deepHardeningSweep) scanHAProxyDHConfig(p model.ProcessInfo, cfgPath string, data []byte) {
	cfgDir := filepath.Dir(cfgPath)
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 4096), int(maxEO14412ConfigBytes))
	for sc.Scan() {
		line := strings.TrimSpace(stripUnquotedHashComment(sc.Text()))
		if line == "" {
			continue
		}
		fields := splitWindowsArgs(line)
		if len(fields) < 2 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "tune.ssl.default-dh-param":
			if bits, err := strconv.Atoi(fields[1]); err == nil && bits > 0 && bits < 2048 {
				s.emitTLSWeakDHFinding(p, cfgPath, fmt.Sprintf("HAProxy tune.ssl.default-dh-param is set to %d bits (<2048)", bits))
			}
		case "ssl-dh-param-file":
			dhPath := resolveRelativeConfigPath(fields[1], cfgDir, cfgDir)
			if res := inspectDHParamPEMFile(dhPath); res.Weak {
				s.emitTLSWeakDHFinding(p, cfgPath, fmt.Sprintf("HAProxy ssl-dh-param-file %s uses weak DH parameters: %s", dhPath, res.Reason))
			}
		case "ssl-default-bind-ciphers":
			if hit := findWeakDHCipherToken(fields[1]); hit != "" {
				s.emitTLSWeakDHFinding(p, cfgPath, fmt.Sprintf("HAProxy ssl-default-bind-ciphers enables weak DH cipher token %q", hit))
			}
		case "bind":
			for i := 1; i+1 < len(fields); i++ {
				if strings.EqualFold(fields[i], "ciphers") {
					if hit := findWeakDHCipherToken(fields[i+1]); hit != "" {
						s.emitTLSWeakDHFinding(p, cfgPath, fmt.Sprintf("HAProxy bind ciphers enables weak DH cipher token %q", hit))
					}
				}
			}
		}
	}
}

func (s *deepHardeningSweep) emitTLSWeakDHFinding(p model.ProcessInfo, cfgPath, reason string) {
	s.addEO14412Finding(model.SecurityFinding{
		CheckID:     "eo14412-tls-weak-dh",
		Severity:    "CRITICAL",
		Title:       fmt.Sprintf("EO 14412 Tier 1: TLS reverse proxy uses weak or deprecated Diffie-Hellman parameters (%s)", filepath.Base(cfgPath)),
		Detail:      fmt.Sprintf("%s (%s): %s.", eo14412SubjectLabel(p), cfgPath, reason),
		Remediation: "Replace DH parameters with RFC 7919 >= 2048-bit safe primes (or disable finite-field DHE in favor of TLS 1.3 / hybrid PQC X25519MLKEM768) and set tune.ssl.default-dh-param >= 2048.",
		PID:         p.PID,
		ProcessName: p.Name,
		AppName:     p.AppName,
		ServedDir:   p.ServedDir,
	}, cfgPath)
}

func findWeakDHCipherToken(cipherStr string) string {
	for _, raw := range strings.Split(cipherStr, ":") {
		tok := strings.TrimSpace(raw)
		if tok == "" || strings.HasPrefix(tok, "!") || strings.HasPrefix(tok, "-") {
			continue
		}
		upper := strings.ToUpper(strings.TrimPrefix(tok, "+"))
		if upper == "EXPORT" ||
			strings.HasPrefix(upper, "EXP-EDH") ||
			strings.HasPrefix(upper, "EXP-DHE") ||
			strings.Contains(upper, "EDH-RSA-DES") ||
			strings.Contains(upper, "DHE-DSS") {
			return tok
		}
	}
	return ""
}

// --- Shared Small Helpers ---

func isWebProxyProcess(p model.ProcessInfo, target string) bool {
	return strings.EqualFold(crossPlatformBase(p.Name), target) ||
		strings.EqualFold(crossPlatformBase(p.Exe), target) ||
		strings.EqualFold(strings.TrimSpace(p.Runtime), target)
}

func extractFlagPathArg(cmdline string, flags ...string) string {
	if strings.TrimSpace(cmdline) == "" {
		return ""
	}
	args := splitWindowsArgs(cmdline)
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			break
		}
		for _, fl := range flags {
			if args[i] == fl && i+1 < len(args) {
				return strings.TrimSpace(args[i+1])
			}
			if strings.HasPrefix(fl, "--") && strings.HasPrefix(args[i], fl+"=") {
				return strings.TrimSpace(args[i][len(fl)+1:])
			}
		}
	}
	return ""
}

func addGlobMatches(pattern string, add func(string)) {
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return
	}
	sort.Strings(matches)
	for _, m := range matches {
		add(m)
	}
}

func unquoteConfigToken(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func resolveRelativeConfigPath(target, cfgDir, fallbackDir string) string {
	if filepath.IsAbs(target) {
		return target
	}
	candidate := filepath.Join(cfgDir, target)
	if fileExists(candidate) || fallbackDir == "" || fallbackDir == cfgDir {
		return candidate
	}
	return filepath.Join(fallbackDir, target)
}
