package agent

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

const (
	maxSSHDConfigReadBytes int64 = 256 << 10 // 256 KiB cap per sshd_config / drop-in file
	maxSSHDConfigFiles           = 64        // max total files opened during sshd_config parsing
	maxSSHDIncludeDepth          = 2         // max Include nesting depth (0=main, 1, 2)
)

type sshdMatchScope int

const (
	sshdMatchGlobal         sshdMatchScope = iota // top-level or Match all
	sshdMatchHighRiskGlobal                       // Match Address 0.0.0.0/0, ::/0, *, Match Host *, Match User *
	sshdMatchHighRiskRoot                         // Match User root (or user list containing root)
	sshdMatchNarrow                               // narrow conditional Match (e.g. 127.0.0.1, 10.0.0.0/8, User deploy)
)

type sshdDirectiveVal struct {
	Value   string
	Keyword string
	Source  string
	Match   string
}

func (d *sshdDirectiveVal) setIfEmpty(val, keyword, source, matchLabel string) {
	if d.Value != "" {
		return
	}
	d.Value, d.Keyword, d.Source, d.Match = val, keyword, source, matchLabel
}

func (d sshdDirectiveVal) isYes() bool { return strings.EqualFold(d.Value, "yes") }

type sshdAuthDirectives struct {
	PermitRootLogin        sshdDirectiveVal
	PasswordAuthentication sshdDirectiveVal
	PermitEmptyPasswords   sshdDirectiveVal
	KbdInteractiveAuth     sshdDirectiveVal
}

type sshdEffectiveConfig struct {
	Loaded                bool
	HasCLIOverrides       bool
	Global                sshdAuthDirectives
	Crypto                sshdCryptoDirectives
	UsePAM                string
	AuthenticationMethods string
	ListenAddresses       []string
	HighRiskGlobal        sshdAuthDirectives
	HighRiskRoot          sshdAuthDirectives
}

type sshdParseState struct {
	rootDir   string
	filesRead int
	active    map[string]bool // active include stack to guard against cycles
	result    sshdEffectiveConfig
}

// --- Per-Sweep Linux OpenSSH (sshd) Orchestration ---

func (s *deepHardeningSweep) auditSSHDProcess(p model.ProcessInfo) {
	cfgPath := resolveSSHDConfigPath(p, s.opts)
	cliCfg := parseSSHDCLIOptions(p.Cmdline)

	var fileCfg sshdEffectiveConfig
	if cfgPath != "" {
		if s.sshdCache == nil {
			s.sshdCache = map[string]sshdEffectiveConfig{}
		}
		var ok bool
		if fileCfg, ok = s.sshdCache[cfgPath]; !ok {
			fileCfg = parseSSHDConfig(cfgPath)
			s.sshdCache[cfgPath] = fileCfg
		}
	}

	if !fileCfg.Loaded && !cliCfg.HasCLIOverrides {
		s.auditSSHDEO14412(p, cfgPath, sshdEffectiveConfig{})
		return
	}

	eff := mergeSSHDConfig(cliCfg, fileCfg)
	displayCfg := firstStr(cfgPath, "sshd command line")
	exp := sshdListenerExposure(p, eff)

	s.auditSSHDRootLogin(p, displayCfg, eff)
	s.auditSSHDEmptyPasswords(p, displayCfg, eff)
	if exp != "" && exp != "loopback" && exp != "none" {
		s.auditSSHDInteractiveAuth(p, displayCfg, exp, eff)
	}
	s.auditSSHDEO14412(p, cfgPath, eff)
}

func (s *deepHardeningSweep) addSSHDFinding(p model.ProcessInfo, sev, title, detail, remediation string) {
	s.addFinding(model.SecurityFinding{
		CheckID:     "linux-sshd-weak-config",
		Severity:    sev,
		Title:       title,
		Detail:      detail,
		Remediation: remediation,
		PID:         p.PID,
		ProcessName: p.Name,
		AppName:     p.AppName,
		ServedDir:   p.ServedDir,
	})
}

func (s *deepHardeningSweep) auditSSHDRootLogin(p model.ProcessInfo, cfgPath string, eff sshdEffectiveConfig) {
	if eff.Global.PermitRootLogin.isYes() {
		s.addSSHDFinding(p, "HIGH",
			"OpenSSH daemon permits direct root login (PermitRootLogin yes)",
			fmt.Sprintf("PID %d (%s) effective sshd configuration from %s (directive in %s) sets PermitRootLogin yes, allowing direct privileged SSH authentication.", p.PID, p.Name, cfgPath, firstStr(eff.Global.PermitRootLogin.Source, cfgPath)),
			"Set PermitRootLogin no (or prohibit-password) in sshd_config / drop-in config and reload sshd.",
		)
		return
	}
	if hit, ok := firstYesDirective(eff.HighRiskGlobal.PermitRootLogin, eff.HighRiskRoot.PermitRootLogin); ok {
		s.addSSHDFinding(p, "HIGH",
			fmt.Sprintf("OpenSSH daemon permits direct root login via %s (PermitRootLogin yes)", hit.Match),
			fmt.Sprintf("PID %d (%s) sshd configuration from %s enables PermitRootLogin yes inside high-risk %s block (directive in %s), allowing direct privileged SSH authentication.", p.PID, p.Name, cfgPath, hit.Match, firstStr(hit.Source, cfgPath)),
			"Remove PermitRootLogin yes from broad or root-targeted Match blocks and set PermitRootLogin no (or prohibit-password).",
		)
	}
}

func (s *deepHardeningSweep) auditSSHDEmptyPasswords(p model.ProcessInfo, cfgPath string, eff sshdEffectiveConfig) {
	if eff.Global.PermitEmptyPasswords.isYes() {
		s.addSSHDFinding(p, "HIGH",
			"OpenSSH daemon permits empty passwords (PermitEmptyPasswords yes)",
			fmt.Sprintf("PID %d (%s) effective sshd configuration from %s (directive in %s) sets PermitEmptyPasswords yes, allowing passwordless SSH login for accounts with empty passwords.", p.PID, p.Name, cfgPath, firstStr(eff.Global.PermitEmptyPasswords.Source, cfgPath)),
			"Set PermitEmptyPasswords no in sshd_config / drop-in config and reload sshd.",
		)
		return
	}
	if hit, ok := firstYesDirective(eff.HighRiskGlobal.PermitEmptyPasswords, eff.HighRiskRoot.PermitEmptyPasswords); ok {
		s.addSSHDFinding(p, "HIGH",
			fmt.Sprintf("OpenSSH daemon permits empty passwords via %s (PermitEmptyPasswords yes)", hit.Match),
			fmt.Sprintf("PID %d (%s) sshd configuration from %s enables PermitEmptyPasswords yes inside high-risk %s block (directive in %s), allowing login to accounts with empty passwords.", p.PID, p.Name, cfgPath, hit.Match, firstStr(hit.Source, cfgPath)),
			"Remove PermitEmptyPasswords yes from broad or root-targeted Match blocks and keep PermitEmptyPasswords no.",
		)
	}
}

func firstYesDirective(candidates ...sshdDirectiveVal) (sshdDirectiveVal, bool) {
	for _, c := range candidates {
		if c.isYes() {
			return c, true
		}
	}
	return sshdDirectiveVal{}, false
}

func (s *deepHardeningSweep) auditSSHDInteractiveAuth(p model.ProcessInfo, cfgPath, exp string, eff sshdEffectiveConfig) {
	keyOnly := authMethodsDisablesPasswordOnly(eff.AuthenticationMethods)

	if eff.Global.PasswordAuthentication.isYes() {
		s.addSSHDFinding(p, "MEDIUM",
			fmt.Sprintf("OpenSSH daemon allows password authentication on %s listener (PasswordAuthentication yes)", exp),
			fmt.Sprintf("PID %d (%s) listens on %s interface with effective PasswordAuthentication yes from %s (directive in %s), enabling remote password brute-force attacks.", p.PID, p.Name, exp, cfgPath, firstStr(eff.Global.PasswordAuthentication.Source, cfgPath)),
			"Set PasswordAuthentication no in sshd_config / drop-in config and enforce SSH key or certificate authentication.",
		)
		return
	}

	// Upstream OpenSSH defaults PasswordAuthentication to yes when omitted from config.
	if eff.Loaded && eff.Global.PasswordAuthentication.Value == "" && !keyOnly {
		s.addSSHDFinding(p, "MEDIUM",
			fmt.Sprintf("OpenSSH daemon allows password authentication on %s listener (PasswordAuthentication defaults to yes)", exp),
			fmt.Sprintf("PID %d (%s) listens on %s interface and %s omits PasswordAuthentication, which defaults to yes in upstream OpenSSH, enabling remote password brute-force attacks.", p.PID, p.Name, exp, cfgPath),
			"Explicitly set PasswordAuthentication no in sshd_config / drop-in config and enforce SSH key or certificate authentication.",
		)
		return
	}

	if hit := eff.HighRiskGlobal.PasswordAuthentication; hit.isYes() {
		s.addSSHDFinding(p, "MEDIUM",
			fmt.Sprintf("OpenSSH daemon allows password authentication on %s listener via %s (PasswordAuthentication yes)", exp, hit.Match),
			fmt.Sprintf("PID %d (%s) listens on %s interface and %s enables PasswordAuthentication yes inside global %s block (directive in %s), enabling remote password brute-force attacks.", p.PID, p.Name, exp, cfgPath, hit.Match, firstStr(hit.Source, cfgPath)),
			"Remove PasswordAuthentication yes from global Match blocks and restrict password auth or enforce SSH keys.",
		)
		return
	}

	s.auditSSHDKbdInteractive(p, cfgPath, exp, eff, keyOnly)
}

func (s *deepHardeningSweep) auditSSHDKbdInteractive(p model.ProcessInfo, cfgPath, exp string, eff sshdEffectiveConfig, keyOnly bool) {
	if strings.EqualFold(eff.UsePAM, "no") {
		return
	}
	if eff.Global.KbdInteractiveAuth.isYes() && !keyOnly {
		kw := firstStr(eff.Global.KbdInteractiveAuth.Keyword, "KbdInteractiveAuthentication")
		s.addSSHDFinding(p, "MEDIUM",
			fmt.Sprintf("OpenSSH daemon allows keyboard-interactive authentication on %s listener (%s yes)", exp, kw),
			fmt.Sprintf("PID %d (%s) listens on %s interface with PasswordAuthentication disabled, yet effective %s yes from %s (directive in %s) can still allow PAM password authentication.", p.PID, p.Name, exp, kw, cfgPath, firstStr(eff.Global.KbdInteractiveAuth.Source, cfgPath)),
			"Set KbdInteractiveAuthentication no (and ChallengeResponseAuthentication no on older OpenSSH) in sshd_config / drop-in config and reload sshd.",
		)
		return
	}
	if hit := eff.HighRiskGlobal.KbdInteractiveAuth; hit.isYes() {
		kw := firstStr(hit.Keyword, "KbdInteractiveAuthentication")
		s.addSSHDFinding(p, "MEDIUM",
			fmt.Sprintf("OpenSSH daemon allows keyboard-interactive authentication on %s listener via %s (%s yes)", exp, hit.Match, kw),
			fmt.Sprintf("PID %d (%s) listens on %s interface and %s enables %s yes inside global %s block (directive in %s), which can still allow PAM password authentication even when PasswordAuthentication no is set.", p.PID, p.Name, exp, cfgPath, kw, hit.Match, firstStr(hit.Source, cfgPath)),
			"Disable KbdInteractiveAuthentication / ChallengeResponseAuthentication inside global Match blocks and reload sshd.",
		)
	}
}

// --- Process Detection, CLI Parsing & Effective Config Merging ---

func isSSHDProcess(p model.ProcessInfo) bool {
	name := strings.ToLower(crossPlatformBase(p.Name))
	if name == "sshd" || strings.HasPrefix(name, "sshd:") || strings.EqualFold(crossPlatformBase(p.Exe), "sshd") {
		return true
	}
	rt := strings.ToLower(strings.TrimSpace(p.Runtime))
	return rt == "sshd" || rt == "openssh"
}

func resolveSSHDConfigPath(p model.ProcessInfo, opts DeepHardeningOptions) string {
	if opts.SSHDConfigPath != "" {
		return opts.SSHDConfigPath
	}
	if p.Cmdline != "" {
		args := splitWindowsArgs(p.Cmdline)
		for i := 0; i < len(args); i++ {
			if args[i] == "--" {
				break
			}
			if args[i] == "-f" && i+1 < len(args) {
				return strings.TrimSpace(args[i+1])
			}
			if strings.HasPrefix(args[i], "-f") && len(args[i]) > 2 {
				return strings.TrimSpace(args[i][2:])
			}
		}
	}
	if opts.HostEtc != "" {
		return filepath.Join(opts.HostEtc, "ssh", "sshd_config")
	}
	if envHostEtc := strings.TrimSpace(os.Getenv("KARON_HOST_ETC")); envHostEtc != "" {
		return filepath.Join(envHostEtc, "ssh", "sshd_config")
	}
	if runtime.GOOS == "linux" {
		return "/etc/ssh/sshd_config"
	}
	return ""
}

// parseSSHDCLIOptions extracts sshd -o Key=Value and -o "Key Value" directives from
// proc.Cmdline using OpenSSH first-match-wins semantics. Only allowlisted security
// directives are retained; raw command-line text is never stored or emitted.
func parseSSHDCLIOptions(cmdline string) sshdEffectiveConfig {
	var cfg sshdEffectiveConfig
	if strings.TrimSpace(cmdline) == "" {
		return cfg
	}
	args := splitWindowsArgs(cmdline)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		var optExpr string
		switch {
		case arg == "-o" && i+1 < len(args):
			optExpr = args[i+1]
			i++
		case strings.HasPrefix(arg, "-o") && len(arg) > 2:
			optExpr = arg[2:]
		default:
			continue
		}
		if key, val := parseSSHDDirective(optExpr); key != "" && val != "" && applySSHDGlobalDirective(&cfg, "", key, val, true) {
			cfg.HasCLIOverrides = true
		}
	}
	return cfg
}

func mergeSSHDConfig(cli, file sshdEffectiveConfig) sshdEffectiveConfig {
	eff := file
	eff.HasCLIOverrides = cli.HasCLIOverrides
	overrideIfSet(&eff.Global.PermitRootLogin, cli.Global.PermitRootLogin)
	overrideIfSet(&eff.Global.PasswordAuthentication, cli.Global.PasswordAuthentication)
	overrideIfSet(&eff.Global.PermitEmptyPasswords, cli.Global.PermitEmptyPasswords)
	overrideIfSet(&eff.Global.KbdInteractiveAuth, cli.Global.KbdInteractiveAuth)
	if cli.UsePAM != "" {
		eff.UsePAM = cli.UsePAM
	}
	if cli.AuthenticationMethods != "" {
		eff.AuthenticationMethods = cli.AuthenticationMethods
	}
	if len(cli.ListenAddresses) > 0 {
		eff.ListenAddresses = append(append([]string(nil), cli.ListenAddresses...), file.ListenAddresses...)
	}
	eff.Crypto = mergeSSHDCrypto(cli.Crypto, file.Crypto)
	return eff
}

func overrideIfSet(dst *sshdDirectiveVal, src sshdDirectiveVal) {
	if src.Value != "" {
		*dst = src
	}
}

// --- sshd_config File, Include & Match Parser ---

func parseSSHDConfig(mainPath string) sshdEffectiveConfig {
	st := &sshdParseState{
		rootDir: filepath.Dir(mainPath),
		active:  map[string]bool{},
	}
	st.parseFile(mainPath, 0, sshdMatchGlobal, "")
	return st.result
}

func (st *sshdParseState) parseFile(path string, depth int, parentScope sshdMatchScope, parentLabel string) {
	if depth > maxSSHDIncludeDepth || st.filesRead >= maxSSHDConfigFiles {
		return
	}
	cleanPath := filepath.Clean(path)
	if st.active[cleanPath] {
		return
	}
	data, err := readDeepHardeningFile(cleanPath, maxSSHDConfigReadBytes)
	if err != nil {
		return
	}
	st.filesRead++
	st.result.Loaded = true
	st.active[cleanPath] = true
	defer delete(st.active, cleanPath)

	curScope, curLabel := parentScope, parentLabel
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 4096), int(maxSSHDConfigReadBytes))

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if key, val := parseSSHDDirective(line); key != "" {
			st.processDirective(cleanPath, depth, parentScope, parentLabel, &curScope, &curLabel, key, val)
		}
	}
}

func (st *sshdParseState) processDirective(
	cleanPath string,
	depth int,
	parentScope sshdMatchScope,
	parentLabel string,
	curScope *sshdMatchScope,
	curLabel *string,
	key, val string,
) {
	switch strings.ToLower(key) {
	case "match":
		childScope, childLabel := classifySSHDMatch(val)
		*curScope, *curLabel = narrowSSHDMatchScope(parentScope, parentLabel, childScope, childLabel)
	case "include":
		if depth < maxSSHDIncludeDepth {
			st.processInclude(val, depth, *curScope, *curLabel)
		}
	default:
		st.applyScopedDirective(*curScope, cleanPath, *curLabel, key, val)
	}
}

func (st *sshdParseState) applyScopedDirective(scope sshdMatchScope, cleanPath, label, key, val string) {
	switch scope {
	case sshdMatchGlobal:
		applySSHDGlobalDirective(&st.result, cleanPath, key, val, false)
	case sshdMatchHighRiskGlobal:
		applySSHDAuthDirective(&st.result.HighRiskGlobal, cleanPath, label, key, val, false)
	case sshdMatchHighRiskRoot:
		applySSHDAuthDirective(&st.result.HighRiskRoot, cleanPath, label, key, val, false)
	}
}

func (st *sshdParseState) processInclude(val string, depth int, curScope sshdMatchScope, curLabel string) {
	for _, pattern := range splitWindowsArgs(val) {
		if st.filesRead >= maxSSHDConfigFiles {
			return
		}
		resolved := pattern
		if !filepath.IsAbs(resolved) {
			resolved = filepath.Join(st.rootDir, resolved)
		}
		matches, err := filepath.Glob(resolved)
		if err != nil || len(matches) == 0 {
			continue
		}
		sort.Strings(matches)
		for _, m := range matches {
			if st.filesRead >= maxSSHDConfigFiles {
				return
			}
			st.parseFile(m, depth+1, curScope, curLabel)
		}
	}
}

func applySSHDGlobalDirective(dst *sshdEffectiveConfig, sourcePath, key, val string, fromCLI bool) bool {
	if applySSHDAuthDirective(&dst.Global, sourcePath, "", key, val, fromCLI) {
		return true
	}
	if applySSHDCryptoDirective(&dst.Crypto, sourcePath, key, val, fromCLI) {
		return true
	}
	tokens := splitWindowsArgs(val)
	if len(tokens) == 0 {
		return false
	}
	switch strings.ToLower(key) {
	case "usepam":
		if dst.UsePAM == "" {
			dst.UsePAM = tokens[0]
		}
	case "authenticationmethods":
		if dst.AuthenticationMethods == "" {
			dst.AuthenticationMethods = strings.Join(tokens, " ")
		}
	case "listenaddress":
		dst.ListenAddresses = append(dst.ListenAddresses, tokens[0])
	default:
		return false
	}
	return true
}

func applySSHDAuthDirective(dst *sshdAuthDirectives, sourcePath, matchLabel, key, val string, fromCLI bool) bool {
	tokens := splitWindowsArgs(val)
	if len(tokens) == 0 {
		return false
	}
	firstVal := tokens[0]
	keyLower := strings.ToLower(key)
	srcFor := func(canonicalKey string) string {
		if fromCLI {
			return fmt.Sprintf("sshd -o %s=%s", canonicalKey, firstVal)
		}
		return sourcePath
	}

	switch keyLower {
	case "permitrootlogin":
		dst.PermitRootLogin.setIfEmpty(firstVal, "PermitRootLogin", srcFor("PermitRootLogin"), matchLabel)
	case "passwordauthentication":
		dst.PasswordAuthentication.setIfEmpty(firstVal, "PasswordAuthentication", srcFor("PasswordAuthentication"), matchLabel)
	case "permitemptypasswords":
		dst.PermitEmptyPasswords.setIfEmpty(firstVal, "PermitEmptyPasswords", srcFor("PermitEmptyPasswords"), matchLabel)
	case "kbdinteractiveauthentication", "challengeresponseauthentication":
		kw := "KbdInteractiveAuthentication"
		if keyLower == "challengeresponseauthentication" {
			kw = "ChallengeResponseAuthentication"
		}
		dst.KbdInteractiveAuth.setIfEmpty(firstVal, kw, srcFor(kw), matchLabel)
	default:
		return false
	}
	return true
}

// --- Directive Tokenization & Match Block Classification ---

// parseSSHDDirective parses "Keyword value", "Keyword=value", and "Keyword = value" lines,
// stripping inline '#' comments outside quotes.
func parseSSHDDirective(line string) (string, string) {
	line = strings.TrimSpace(stripUnquotedHashComment(line))
	if line == "" {
		return "", ""
	}
	i := 0
	for i < len(line) && line[i] != ' ' && line[i] != '\t' && line[i] != '=' {
		i++
	}
	key := line[:i]
	rest := strings.TrimSpace(line[i:])
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimSpace(rest[1:])
	}
	return key, rest
}

func stripUnquotedHashComment(s string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
		} else if ch == '#' {
			return s[:i]
		}
	}
	return s
}

type sshdMatchCriterion struct {
	key     string
	pattern string
}

var sshdMatchKeyNames = map[string]string{
	"address":      "Address",
	"localaddress": "LocalAddress",
	"host":         "Host",
	"group":        "Group",
}

func parseSSHDMatchCriteria(tokens []string) ([]sshdMatchCriterion, bool) {
	var pairs []sshdMatchCriterion
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if strings.EqualFold(tok, "all") {
			if len(tokens) == 1 {
				return nil, true
			}
			continue
		}
		if eq := strings.IndexByte(tok, '='); eq > 0 {
			pairs = append(pairs, sshdMatchCriterion{key: strings.ToLower(tok[:eq]), pattern: tok[eq+1:]})
			continue
		}
		if i+1 >= len(tokens) {
			return nil, false
		}
		pairs = append(pairs, sshdMatchCriterion{key: strings.ToLower(tok), pattern: tokens[i+1]})
		i++
	}
	return pairs, false
}

func classifySSHDMatch(val string) (sshdMatchScope, string) {
	tokens := splitWindowsArgs(val)
	if len(tokens) == 0 {
		return sshdMatchNarrow, ""
	}
	pairs, isAll := parseSSHDMatchCriteria(tokens)
	if isAll {
		return sshdMatchGlobal, "Match all"
	}
	if len(pairs) == 0 {
		return sshdMatchNarrow, ""
	}

	allGlobal, rootTargeted := true, false
	var labelParts []string
	for _, c := range pairs {
		switch c.key {
		case "address", "localaddress":
			if !sshdPatternListMatches(c.pattern, isGlobalAddrToken) {
				return sshdMatchNarrow, ""
			}
			labelParts = append(labelParts, sshdMatchKeyNames[c.key]+" "+c.pattern)
		case "host", "group":
			if !sshdPatternListMatches(c.pattern, isWildcardToken) {
				return sshdMatchNarrow, ""
			}
			labelParts = append(labelParts, sshdMatchKeyNames[c.key]+" "+c.pattern)
		case "user":
			matchesAll, matchesRoot := classifySSHDUserPattern(c.pattern)
			if !matchesAll && !matchesRoot {
				return sshdMatchNarrow, ""
			}
			allGlobal = allGlobal && matchesAll
			rootTargeted = rootTargeted || matchesRoot
			labelParts = append(labelParts, "User "+c.pattern)
		default:
			return sshdMatchNarrow, ""
		}
	}

	label := "Match " + strings.Join(labelParts, " ")
	if allGlobal {
		return sshdMatchHighRiskGlobal, label
	}
	if rootTargeted {
		return sshdMatchHighRiskRoot, label
	}
	return sshdMatchNarrow, ""
}

func narrowSSHDMatchScope(parentScope sshdMatchScope, parentLabel string, childScope sshdMatchScope, childLabel string) (sshdMatchScope, string) {
	if parentScope == sshdMatchGlobal {
		return childScope, childLabel
	}
	if parentScope == sshdMatchNarrow || childScope == sshdMatchNarrow {
		return sshdMatchNarrow, ""
	}
	if childScope == sshdMatchGlobal {
		return parentScope, parentLabel
	}
	if parentScope == sshdMatchHighRiskRoot || childScope == sshdMatchHighRiskRoot {
		return sshdMatchHighRiskRoot, firstStr(parentLabel, childLabel)
	}
	return sshdMatchHighRiskGlobal, firstStr(parentLabel, childLabel)
}

func classifySSHDUserPattern(pattern string) (matchesAll, matchesRoot bool) {
	var sawWildcard, sawRoot, negatedRoot, negatedAny bool
	for _, raw := range strings.Split(pattern, ",") {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if strings.HasPrefix(item, "!") {
			neg := strings.TrimSpace(item[1:])
			negatedAny = true
			if neg == "*" || strings.EqualFold(neg, "root") {
				negatedRoot = true
			}
			continue
		}
		if item == "*" {
			sawWildcard, sawRoot = true, true
		} else if strings.EqualFold(item, "root") {
			sawRoot = true
		}
	}
	if negatedRoot {
		return false, false
	}
	return sawWildcard && !negatedAny, sawRoot
}

func isGlobalAddrToken(tok string) bool { return tok == "*" || tok == "0.0.0.0/0" || tok == "::/0" }
func isWildcardToken(tok string) bool   { return tok == "*" }

func sshdPatternListMatches(pattern string, pred func(string) bool) bool {
	var matched bool
	for _, raw := range strings.Split(pattern, ",") {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if strings.HasPrefix(item, "!") {
			if pred(strings.TrimSpace(item[1:])) {
				return false
			}
			continue
		}
		if pred(item) {
			matched = true
		}
	}
	return matched
}

// authMethodsDisablesPasswordOnly returns true when AuthenticationMethods explicitly
// requires a non-password factor (such as publickey, hostbased, or gssapi-with-mic)
// across every configured authentication chain.
func authMethodsDisablesPasswordOnly(methods string) bool {
	alternatives := splitWindowsArgs(methods)
	if len(alternatives) == 0 {
		return false
	}
	for _, alt := range alternatives {
		if strings.EqualFold(alt, "any") {
			return false
		}
		hasNonPasswordFactor := false
		for _, factor := range strings.Split(alt, ",") {
			switch strings.ToLower(strings.TrimSpace(factor)) {
			case "publickey", "hostbased", "gssapi-with-mic", "gssapi-keyex":
				hasNonPasswordFactor = true
			}
		}
		if !hasNonPasswordFactor {
			return false
		}
	}
	return true
}

func sshdListenerExposure(p model.ProcessInfo, eff sshdEffectiveConfig) string {
	if best := highestBindingExposure(p.ListeningBindings); best != "" {
		if strings.EqualFold(p.Exposure, "internet") && best != "loopback" {
			return "internet"
		}
		return best
	}
	if p.Exposure != "" {
		return strings.ToLower(strings.TrimSpace(p.Exposure))
	}
	if best := highestListenAddrExposure(eff.ListenAddresses); best != "" {
		return best
	}
	// OpenSSH listens on 0.0.0.0:22 / [::]:22 by default when no explicit exposure is set.
	return "network"
}

func highestBindingExposure(bindings []string) string {
	best := ""
	for _, b := range bindings {
		host, _, err := net.SplitHostPort(strings.TrimSpace(b))
		if err != nil {
			continue
		}
		if exp := classifyBindExposure(host); exposureRank(exp) > exposureRank(best) {
			best = exp
		}
	}
	return best
}

func highestListenAddrExposure(addrs []string) string {
	best := ""
	for _, addr := range addrs {
		host := strings.Trim(addr, "[]")
		if h, _, err := net.SplitHostPort(addr); err == nil {
			host = h
		}
		if exp := classifyBindExposure(host); exposureRank(exp) > exposureRank(best) {
			best = exp
		}
	}
	return best
}
