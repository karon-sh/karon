package agent

import (
	"bufio"
	"bytes"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

// --- Passive IPsec / strongSwan / Libreswan IKE Audits ---

var ikeDeprecatedDHTokens = map[string]bool{
	// RFC 5114 IKE groups 22, 23, 24 (deprecated under EO 14412 Tier 1)
	"modp1024s160": true,
	"modp2048s224": true,
	"modp2048s256": true,
	"dh22":         true,
	"dh23":         true,
	"dh24":         true,
	"group22":      true,
	"group23":      true,
	"group24":      true,
	// Weak MODP groups < 2048 bits
	"modp768":  true,
	"modp1024": true,
	"modp1536": true,
	"dh1":      true,
	"dh2":      true,
	"dh5":      true,
	"group1":   true,
	"group2":   true,
	"group5":   true,
}

var ikeAcceleratedECCTokens = map[string]bool{
	"ecp256":     true,
	"curve25519": true,
	"x25519":     true,
	"dh19":       true,
	"dh31":       true,
	"group19":    true,
	"group31":    true,
}

var ikeInterimBridgeTokens = map[string]bool{
	"ecp384":  true,
	"ecp521":  true,
	"dh20":    true,
	"dh21":    true,
	"group20": true,
	"group21": true,
}

type eo14412ConfigWalk struct {
	filesRead int
	visited   map[string]bool
	active    map[string]bool
}

func isIPsecProcess(p model.ProcessInfo) bool {
	names := []string{
		strings.ToLower(crossPlatformBase(p.Name)),
		strings.ToLower(crossPlatformBase(p.Exe)),
		strings.ToLower(strings.TrimSpace(p.Runtime)),
	}
	for _, n := range names {
		switch n {
		case "charon", "charon-systemd", "starter", "pluto", "strongswan", "libreswan":
			return true
		}
	}
	return false
}

func (s *deepHardeningSweep) auditEO14412IPsec(procs []model.ProcessInfo, etcRoot string) {
	ipsecProc := model.ProcessInfo{Name: "strongswan", Runtime: "ipsec"}
	var extraConfigs []string
	for _, p := range procs {
		if !isIPsecProcess(p) {
			continue
		}
		if ipsecProc.PID == 0 {
			ipsecProc = p
		}
		if cfg := extractFlagPathArg(p.Cmdline, "-f", "--file", "--config"); cfg != "" {
			extraConfigs = append(extraConfigs, cfg)
		}
	}

	candidates := collectIPsecConfigCandidates(etcRoot, extraConfigs)
	if len(candidates) == 0 {
		return
	}

	walk := &eo14412ConfigWalk{
		visited: make(map[string]bool),
		active:  make(map[string]bool),
	}
	for _, path := range candidates {
		if walk.filesRead >= maxEO14412ConfigFiles {
			break
		}
		s.scanIPsecConfigFile(ipsecProc, path, 0, walk)
	}
}

func collectIPsecConfigCandidates(etcRoot string, extra []string) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(p string) {
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		if !strings.HasSuffix(strings.ToLower(clean), ".conf") || IsSensitivePathBlocked(clean) {
			return
		}
		if !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}

	for _, p := range extra {
		add(p)
	}
	if etcRoot == "" {
		return out
	}

	add(filepath.Join(etcRoot, "swanctl", "swanctl.conf"))
	addGlobMatches(filepath.Join(etcRoot, "swanctl", "conf.d", "*.conf"), add)
	add(filepath.Join(etcRoot, "ipsec.conf"))
	// Strictly top-level *.conf under ipsec.d (never private/ or .secrets).
	addGlobMatches(filepath.Join(etcRoot, "ipsec.d", "*.conf"), add)
	return out
}

func (s *deepHardeningSweep) scanIPsecConfigFile(p model.ProcessInfo, path string, depth int, walk *eo14412ConfigWalk) {
	if depth > maxEO14412IncludeDepth || walk.filesRead >= maxEO14412ConfigFiles {
		return
	}
	clean := filepath.Clean(path)
	if !strings.HasSuffix(strings.ToLower(clean), ".conf") || walk.visited[clean] || walk.active[clean] {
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

	res := parseIKEConfigDirectives(data)
	if len(res.DeprecatedDH) > 0 {
		s.addEO14412Finding(model.SecurityFinding{
			CheckID:     "eo14412-ike-deprecated-dh",
			Severity:    "CRITICAL",
			Title:       fmt.Sprintf("EO 14412 Tier 1: IPsec/IKE configures deprecated Diffie-Hellman groups (%s)", filepath.Base(clean)),
			Detail:      fmt.Sprintf("%s IPsec configuration %s specifies deprecated IKE DH group(s): %s.", eo14412SubjectLabel(p), clean, strings.Join(res.DeprecatedDH, ", ")),
			Remediation: "Remove RFC 5114 groups 22/23/24 and MODP < 2048 groups from swanctl.conf/ipsec.conf and migrate to hybrid PQC (ke1_mlkem768) or interim ecp384/ecp521.",
			PID:         p.PID,
			ProcessName: p.Name,
			AppName:     p.AppName,
			ServedDir:   p.ServedDir,
		}, clean)
	}
	if len(res.AcceleratedECC) > 0 {
		s.addEO14412Finding(model.SecurityFinding{
			CheckID:     "eo14412-ike-accelerated-ecc",
			Severity:    "HIGH",
			Title:       fmt.Sprintf("EO 14412 Tier 2: IPsec/IKE uses P-256/Curve25519 without hybrid PQC or P-384/P-521 (%s)", filepath.Base(clean)),
			Detail:      fmt.Sprintf("%s IPsec configuration %s specifies accelerated-migration ECC group(s) (%s) without ML-KEM hybrid PQC or ecp384/ecp521.", eo14412SubjectLabel(p), clean, strings.Join(res.AcceleratedECC, ", ")),
			Remediation: "Enable IKEv2 hybrid PQC (ke1_mlkem768 / ke1_mlkem1024) or interim bridge ecp384/ecp521 in strongSwan/Libreswan proposals.",
			PID:         p.PID,
			ProcessName: p.Name,
			AppName:     p.AppName,
			ServedDir:   p.ServedDir,
		}, clean)
	}

	if depth < maxEO14412IncludeDepth {
		baseDir := filepath.Dir(clean)
		for _, inc := range res.Includes {
			resolved := inc
			if !filepath.IsAbs(resolved) {
				resolved = filepath.Join(baseDir, resolved)
			}
			matches, err := filepath.Glob(resolved)
			if err != nil {
				continue
			}
			sort.Strings(matches)
			for _, m := range matches {
				if walk.filesRead >= maxEO14412ConfigFiles {
					return
				}
				s.scanIPsecConfigFile(p, m, depth+1, walk)
			}
		}
	}
}

type ikeParseResult struct {
	DeprecatedDH   []string
	AcceleratedECC []string
	Includes       []string
}

func parseIKEConfigDirectives(data []byte) ikeParseResult {
	var res ikeParseResult
	depSeen := make(map[string]bool)
	eccSeen := make(map[string]bool)

	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 4096), int(maxEO14412ConfigBytes))
	for sc.Scan() {
		line := strings.TrimSpace(stripUnquotedHashComment(sc.Text()))
		if line == "" {
			continue
		}
		key, val := parseSSHDDirective(line)
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "include":
			for _, tok := range splitWindowsArgs(val) {
				res.Includes = append(res.Includes, strings.TrimRight(tok, ";"))
			}
		case "proposals", "esp_proposals", "ike", "esp":
			depHits, eccHits := classifyIKEProposalValue(val)
			for _, h := range depHits {
				if !depSeen[h] {
					depSeen[h] = true
					res.DeprecatedDH = append(res.DeprecatedDH, h)
				}
			}
			for _, h := range eccHits {
				if !eccSeen[h] {
					eccSeen[h] = true
					res.AcceleratedECC = append(res.AcceleratedECC, h)
				}
			}
		}
	}
	return res
}

func classifyIKEProposalValue(val string) (deprecatedDH, acceleratedECC []string) {
	depSeen := make(map[string]bool)
	eccSeen := make(map[string]bool)
	hasBridgeOrPQC := false

	for _, tok := range tokenizeIKEProposal(val) {
		if ikeDeprecatedDHTokens[tok] && !depSeen[tok] {
			depSeen[tok] = true
			deprecatedDH = append(deprecatedDH, tok)
		}
		if ikeInterimBridgeTokens[tok] || strings.Contains(tok, "mlkem") {
			hasBridgeOrPQC = true
		}
		if ikeAcceleratedECCTokens[tok] && !eccSeen[tok] {
			eccSeen[tok] = true
			acceleratedECC = append(acceleratedECC, tok)
		}
	}
	if hasBridgeOrPQC {
		return deprecatedDH, nil
	}
	return deprecatedDH, acceleratedECC
}

func tokenizeIKEProposal(val string) []string {
	cleaned := strings.NewReplacer(",", " ", ";", " ", `"`, " ", "'", " ", "\t", " ").Replace(val)
	var out []string
	for _, proposal := range strings.Fields(cleaned) {
		proposal = strings.TrimRight(proposal, "!")
		for _, tok := range strings.Split(proposal, "-") {
			t := strings.ToLower(strings.Trim(tok, "!"))
			if t != "" {
				out = append(out, t)
			}
		}
	}
	return out
}
