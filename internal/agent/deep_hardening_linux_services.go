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
	"strconv"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

const (
	maxSSHDConfigReadBytes  int64 = 256 << 10 // 256 KiB cap per sshd_config / drop-in file
	maxSSHDConfigFiles            = 64        // max total files opened during sshd_config parsing
	maxSSHDIncludeDepth           = 2         // max Include nesting depth (0=main, 1, 2)
	maxSystemdUnitReadBytes int64 = 256 << 10 // 256 KiB cap per systemd unit / drop-in file
	maxSystemdDropInFiles         = 64        // max drop-in files per systemd unit
	maxProcCgroupReadBytes  int64 = 64 << 10  // 64 KiB cap for /proc/<pid>/cgroup
	maxProcCommReadBytes    int64 = 4 << 10   // 4 KiB cap for /proc/<pid>/comm
)

var defaultSystemdUnitDirs = []string{
	"/etc/systemd/system",
	"/run/systemd/system",
	"/usr/lib/systemd/system",
	"/lib/systemd/system",
}

// --- Per-Sweep Linux OpenSSH & systemd Orchestration ---

func (s *deepHardeningSweep) auditSSHDProcess(p model.ProcessInfo) {
	cfgPath := resolveSSHDConfigPath(p, s.opts)
	if cfgPath == "" {
		return
	}
	if s.sshdCache == nil {
		s.sshdCache = map[string]sshdEffectiveConfig{}
	}
	eff, ok := s.sshdCache[cfgPath]
	if !ok {
		eff = parseSSHDConfig(cfgPath)
		s.sshdCache[cfgPath] = eff
	}
	if !eff.Loaded {
		return
	}
	if strings.EqualFold(eff.PermitRootLogin, "yes") {
		s.addFinding(model.SecurityFinding{
			CheckID:     "linux-sshd-weak-config",
			Severity:    "HIGH",
			Title:       "OpenSSH daemon permits direct root login (PermitRootLogin yes)",
			Detail:      fmt.Sprintf("PID %d (%s) effective sshd configuration from %s (directive in %s) sets PermitRootLogin yes, allowing direct privileged SSH authentication.", p.PID, p.Name, cfgPath, firstStr(eff.PermitRootLoginSource, cfgPath)),
			Remediation: "Set PermitRootLogin no (or prohibit-password) in sshd_config / drop-in config and reload sshd.",
			PID:         p.PID,
			ProcessName: p.Name,
			AppName:     p.AppName,
			ServedDir:   p.ServedDir,
		})
	}
	if !strings.EqualFold(eff.PasswordAuthentication, "yes") {
		return
	}
	exp := sshdListenerExposure(p, eff)
	if exp == "" || exp == "loopback" || exp == "none" {
		return
	}
	s.addFinding(model.SecurityFinding{
		CheckID:     "linux-sshd-weak-config",
		Severity:    "MEDIUM",
		Title:       fmt.Sprintf("OpenSSH daemon allows password authentication on %s listener (PasswordAuthentication yes)", exp),
		Detail:      fmt.Sprintf("PID %d (%s) listens on %s interface with effective PasswordAuthentication yes from %s (directive in %s), enabling remote password brute-force attacks.", p.PID, p.Name, exp, cfgPath, firstStr(eff.PasswordAuthSource, cfgPath)),
		Remediation: "Set PasswordAuthentication no in sshd_config / drop-in config and enforce SSH key or certificate authentication.",
		PID:         p.PID,
		ProcessName: p.Name,
		AppName:     p.AppName,
		ServedDir:   p.ServedDir,
	})
}

func (s *deepHardeningSweep) auditSystemdProcess(p model.ProcessInfo) {
	unitName := resolveSystemdServiceUnit(p, s.opts.ProcRoot)
	if unitName == "" {
		return
	}
	if s.systemdCache == nil {
		s.systemdCache = map[string]*systemdServiceHardening{}
	}
	svcCfg, cached := s.systemdCache[unitName]
	if !cached {
		svcCfg = loadSystemdServiceHardening(unitName, s.opts)
		s.systemdCache[unitName] = svcCfg
	}
	if svcCfg == nil || !svcCfg.Found {
		return
	}
	missing := svcCfg.missingSandboxing()
	if len(missing) == 0 {
		return
	}
	s.addFinding(buildSystemdHardeningFinding(p, unitName, svcCfg, missing))
}

func buildSystemdHardeningFinding(p model.ProcessInfo, unitName string, svcCfg *systemdServiceHardening, missing []string) model.SecurityFinding {
	sev := "MEDIUM"
	title := fmt.Sprintf("Systemd service %s missing sandboxing directives (%s)", unitName, strings.Join(missing, ", "))
	detail := fmt.Sprintf("PID %d (%s) managed by systemd unit %s (%s) omits sandboxing directives: %s.", p.PID, p.Name, unitName, svcCfg.PrimaryPath, strings.Join(missing, ", "))
	if svcCfg.isExplicitRoot() && isPublicOrWildcardListener(p) {
		sev = "HIGH"
		title = fmt.Sprintf("Systemd service %s runs as explicit User=root on public/wildcard listener without sandboxing", unitName)
		detail = fmt.Sprintf("PID %d (%s) managed by systemd unit %s (%s) explicitly sets User=%s on a public/wildcard network listener while missing sandboxing directives: %s.", p.PID, p.Name, unitName, svcCfg.PrimaryPath, svcCfg.User, strings.Join(missing, ", "))
	}
	return model.SecurityFinding{
		CheckID:     "linux-systemd-hardening",
		Severity:    sev,
		Title:       title,
		Detail:      detail,
		Remediation: "Configure a dedicated non-root User= and enable NoNewPrivileges=yes, ProtectSystem=strict, and PrivateTmp=yes under [Service] via a systemd drop-in override.",
		PID:         p.PID,
		ProcessName: p.Name,
		AppName:     p.AppName,
		ServedDir:   p.ServedDir,
	}
}

// --- Linux OpenSSH (sshd_config) Helpers ---

func isSSHDProcess(p model.ProcessInfo) bool {
	name := strings.ToLower(crossPlatformBase(p.Name))
	if name == "sshd" || strings.HasPrefix(name, "sshd:") {
		return true
	}
	exeBase := strings.ToLower(crossPlatformBase(p.Exe))
	if exeBase == "sshd" {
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
			if args[i] == "-f" && i+1 < len(args) {
				return strings.TrimSpace(args[i+1])
			}
			if strings.HasPrefix(args[i], "-f") && len(args[i]) > 2 {
				return strings.TrimSpace(args[i][2:])
			}
		}
	}
	if runtime.GOOS == "linux" {
		return "/etc/ssh/sshd_config"
	}
	return ""
}

type sshdEffectiveConfig struct {
	Loaded                 bool
	PermitRootLogin        string
	PermitRootLoginSource  string
	PasswordAuthentication string
	PasswordAuthSource     string
	ListenAddresses        []string
}

type sshdParseState struct {
	rootDir   string
	filesRead int
	active    map[string]bool // active include stack to guard against cycles
	result    sshdEffectiveConfig
}

func parseSSHDConfig(mainPath string) sshdEffectiveConfig {
	st := &sshdParseState{
		rootDir: filepath.Dir(mainPath),
		active:  map[string]bool{},
	}
	st.parseFile(mainPath, 0, false)
	return st.result
}

func (st *sshdParseState) parseFile(path string, depth int, parentConditional bool) {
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

	inConditional := parentConditional
	sc := bufio.NewScanner(bytes.NewReader(data))
	// Allow long lines up to the bounded file size.
	sc.Buffer(make([]byte, 4096), int(maxSSHDConfigReadBytes))

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val := parseSSHDDirective(line)
		if key == "" {
			continue
		}
		st.processDirective(cleanPath, depth, parentConditional, &inConditional, key, val)
	}
}

func (st *sshdParseState) processDirective(cleanPath string, depth int, parentConditional bool, inConditional *bool, key, val string) {
	keyLower := strings.ToLower(key)
	if keyLower == "match" {
		// If already inside a conditional Include from a parent Match block, stay conditional.
		if parentConditional {
			*inConditional = true
		} else {
			*inConditional = !isSSHDMatchAll(val)
		}
		return
	}

	if keyLower == "include" {
		if depth < maxSSHDIncludeDepth {
			st.processInclude(val, depth, *inConditional)
		}
		return
	}

	if *inConditional {
		return
	}
	st.applyGlobalDirective(cleanPath, keyLower, val)
}

func (st *sshdParseState) processInclude(val string, depth int, inConditional bool) {
	for _, pattern := range splitSSHDTokens(val) {
		if st.filesRead >= maxSSHDConfigFiles {
			return
		}
		resolvedPattern := pattern
		if !filepath.IsAbs(resolvedPattern) {
			resolvedPattern = filepath.Join(st.rootDir, resolvedPattern)
		}
		matches, err := filepath.Glob(resolvedPattern)
		if err != nil || len(matches) == 0 {
			continue
		}
		sort.Strings(matches)
		for _, m := range matches {
			if st.filesRead >= maxSSHDConfigFiles {
				return
			}
			st.parseFile(m, depth+1, inConditional)
		}
	}
}

func (st *sshdParseState) applyGlobalDirective(cleanPath, keyLower, val string) {
	tokens := splitSSHDTokens(val)
	if len(tokens) == 0 {
		return
	}
	firstVal := tokens[0]

	switch keyLower {
	case "permitrootlogin":
		if st.result.PermitRootLogin == "" {
			st.result.PermitRootLogin = firstVal
			st.result.PermitRootLoginSource = cleanPath
		}
	case "passwordauthentication":
		if st.result.PasswordAuthentication == "" {
			st.result.PasswordAuthentication = firstVal
			st.result.PasswordAuthSource = cleanPath
		}
	case "listenaddress":
		st.result.ListenAddresses = append(st.result.ListenAddresses, firstVal)
	}
}

// parseSSHDDirective parses "Keyword value", "Keyword=value", and "Keyword = value" lines,
// stripping inline '#' comments outside quotes.
func parseSSHDDirective(line string) (string, string) {
	line = stripUnquotedHashComment(line)
	line = strings.TrimSpace(line)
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
			continue
		}
		if ch == '#' {
			return s[:i]
		}
	}
	return s
}

func splitSSHDTokens(s string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	inTok := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		switch ch {
		case '"', '\'':
			quote = ch
			inTok = true
		case ' ', '\t':
			if inTok {
				out = append(out, cur.String())
				cur.Reset()
				inTok = false
			}
		default:
			cur.WriteByte(ch)
			inTok = true
		}
	}
	if inTok {
		out = append(out, cur.String())
	}
	return out
}

func isSSHDMatchAll(val string) bool {
	tokens := splitSSHDTokens(val)
	return len(tokens) == 1 && strings.EqualFold(tokens[0], "all")
}

func sshdListenerExposure(p model.ProcessInfo, eff sshdEffectiveConfig) string {
	if len(p.ListeningBindings) > 0 {
		best := ""
		for _, b := range p.ListeningBindings {
			host, _, err := net.SplitHostPort(strings.TrimSpace(b))
			if err != nil {
				continue
			}
			exp := classifyBindExposure(host)
			if exposureRank(exp) > exposureRank(best) {
				best = exp
			}
		}
		if best != "" {
			if strings.EqualFold(p.Exposure, "internet") && best != "loopback" {
				return "internet"
			}
			return best
		}
	}
	if p.Exposure != "" {
		return strings.ToLower(strings.TrimSpace(p.Exposure))
	}
	if len(eff.ListenAddresses) > 0 {
		best := ""
		for _, addr := range eff.ListenAddresses {
			host := addr
			if h, _, err := net.SplitHostPort(addr); err == nil {
				host = h
			} else {
				host = strings.Trim(addr, "[]")
			}
			exp := classifyBindExposure(host)
			if exposureRank(exp) > exposureRank(best) {
				best = exp
			}
		}
		if best != "" {
			return best
		}
	}
	if len(p.ListeningPorts) > 0 {
		return "network"
	}
	// OpenSSH listens on 0.0.0.0:22 / [::]:22 by default when no explicit exposure is set.
	return "network"
}

// --- Linux systemd Unit Hardening Helpers ---

func resolveSystemdServiceUnit(p model.ProcessInfo, procRoot string) string {
	liveProc := false
	if procRoot == "" {
		procRoot = "/proc"
		liveProc = true
	}
	pidStr := strconv.Itoa(int(p.PID))

	// Verify /proc/<pid>/comm on live /proc (and whenever comm is present in injected ProcRoot)
	// so PID reuse or synthetic test PIDs never match an unrelated host service.
	commPath := filepath.Join(procRoot, pidStr, "comm")
	commData, commErr := readDeepHardeningFile(commPath, maxProcCommReadBytes)
	if liveProc {
		if commErr != nil || !commMatchesProcess(string(commData), p) {
			return ""
		}
	} else if commErr == nil && !commMatchesProcess(string(commData), p) {
		return ""
	}

	cgroupPath := filepath.Join(procRoot, pidStr, "cgroup")
	cgData, err := readDeepHardeningFile(cgroupPath, maxProcCgroupReadBytes)
	if err != nil {
		return ""
	}
	return extractSystemdServiceFromCgroup(string(cgData))
}

func commMatchesProcess(comm string, p model.ProcessInfo) bool {
	comm = strings.TrimSpace(comm)
	if comm == "" {
		return false
	}
	candidates := []string{
		crossPlatformBase(p.Name),
		crossPlatformBase(p.Exe),
	}
	for _, cand := range candidates {
		cand = strings.TrimSpace(cand)
		if cand == "" {
			continue
		}
		if strings.EqualFold(comm, cand) {
			return true
		}
		// Linux /proc/<pid>/comm truncates process names at TASK_COMM_LEN-1 (15 bytes).
		if len(cand) > 15 && strings.EqualFold(comm, cand[:15]) {
			return true
		}
	}
	return false
}

func extractSystemdServiceFromCgroup(cgroupContent string) string {
	var fallback string
	sc := bufio.NewScanner(strings.NewReader(cgroupContent))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		hierID, controllers, cgPath := parts[0], parts[1], strings.TrimSpace(parts[2])
		unit := serviceUnitFromCgroupPath(cgPath)
		if unit == "" {
			continue
		}
		// Prefer cgroup v2 unified hierarchy ("0::") or v1 "name=systemd".
		if (hierID == "0" && controllers == "") || strings.Contains(controllers, "systemd") {
			return unit
		}
		if fallback == "" {
			fallback = unit
		}
	}
	return fallback
}

func serviceUnitFromCgroupPath(cgPath string) string {
	cgPath = strings.TrimRight(cgPath, "/")
	if cgPath == "" {
		return ""
	}
	seg := cgPath
	if idx := strings.LastIndex(cgPath, "/"); idx >= 0 {
		seg = cgPath[idx+1:]
	}
	if !strings.HasSuffix(seg, ".service") {
		return ""
	}
	// Reject path traversal or invalid unit names.
	if seg == ".service" || strings.Contains(seg, "..") || strings.ContainsAny(seg, `/\`) {
		return ""
	}
	return seg
}

type systemdServiceHardening struct {
	Found           bool
	PrimaryPath     string
	User            string
	NoNewPrivileges string
	ProtectSystem   string
	PrivateTmp      string
}

func (s *systemdServiceHardening) missingSandboxing() []string {
	var missing []string
	if !isSystemdTruthy(s.NoNewPrivileges) {
		missing = append(missing, "NoNewPrivileges=yes")
	}
	if !isSystemdProtectSystemEnabled(s.ProtectSystem) {
		missing = append(missing, "ProtectSystem=strict")
	}
	if !isSystemdPrivateTmpEnabled(s.PrivateTmp) {
		missing = append(missing, "PrivateTmp=yes")
	}
	return missing
}

func (s *systemdServiceHardening) isExplicitRoot() bool {
	u := strings.ToLower(strings.TrimSpace(s.User))
	return u == "root" || u == "0"
}

func loadSystemdServiceHardening(unitName string, opts DeepHardeningOptions) *systemdServiceHardening {
	unitDirs := opts.SystemdUnitDirs
	if len(unitDirs) == 0 {
		unitDirs = defaultSystemdUnitDirs
	}

	templateName := systemdTemplateUnitName(unitName)
	primaryPath := locateSystemdPrimaryUnit(unitName, templateName, unitDirs, opts.SystemdUnitPaths)
	if primaryPath == "" {
		return nil
	}

	res := &systemdServiceHardening{
		PrimaryPath: primaryPath,
	}
	if !applySystemdUnitFile(primaryPath, res) {
		return nil
	}
	res.Found = true

	dropInDirs := resolveSystemdDropInDirs(primaryPath, unitDirs, opts)
	applied := 0
	if templateName != "" {
		applied += applySystemdDropIns(dropInDirs, templateName, maxSystemdDropInFiles-applied, res)
	}
	applySystemdDropIns(dropInDirs, unitName, maxSystemdDropInFiles-applied, res)

	return res
}

func locateSystemdPrimaryUnit(unitName, templateName string, unitDirs []string, unitPaths map[string]string) string {
	if unitPaths != nil {
		if p := unitPaths[unitName]; p != "" {
			return p
		}
		if templateName != "" {
			if p := unitPaths[templateName]; p != "" {
				return p
			}
		}
	}
	if p := findSystemdUnitInDirs(unitDirs, unitName); p != "" {
		return p
	}
	if templateName != "" {
		return findSystemdUnitInDirs(unitDirs, templateName)
	}
	return ""
}

func findSystemdUnitInDirs(unitDirs []string, name string) string {
	for _, dir := range unitDirs {
		cand := filepath.Join(dir, name)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	return ""
}

func resolveSystemdDropInDirs(primaryPath string, unitDirs []string, opts DeepHardeningOptions) []string {
	if opts.SystemdUnitPaths == nil {
		return unitDirs
	}
	dropInDirs := []string{filepath.Dir(primaryPath)}
	if len(opts.SystemdUnitDirs) > 0 {
		dropInDirs = append(dropInDirs, opts.SystemdUnitDirs...)
	}
	return dropInDirs
}

func applySystemdDropIns(dropInDirs []string, unitName string, maxFiles int, dst *systemdServiceHardening) int {
	applied := 0
	for _, p := range collectSystemdDropIns(dropInDirs, unitName, maxFiles) {
		if applySystemdUnitFile(p, dst) {
			applied++
		}
	}
	return applied
}

func systemdTemplateUnitName(unitName string) string {
	at := strings.Index(unitName, "@")
	if at <= 0 {
		return ""
	}
	suffix := strings.LastIndex(unitName, ".")
	if suffix <= at {
		return ""
	}
	if suffix == at+1 {
		return "" // already a template unit
	}
	return unitName[:at+1] + unitName[suffix:]
}

func collectSystemdDropIns(dirs []string, unitName string, maxFiles int) []string {
	if maxFiles <= 0 {
		return nil
	}
	byName := map[string]string{}
	seenDir := map[string]bool{}
	// Walk highest-to-lowest priority dirs: first occurrence of a filename wins.
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		dDir := filepath.Clean(filepath.Join(dir, unitName+".d"))
		if seenDir[dDir] {
			continue
		}
		seenDir[dDir] = true
		entries, err := os.ReadDir(dDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
				continue
			}
			if _, exists := byName[e.Name()]; !exists {
				byName[e.Name()] = filepath.Join(dDir, e.Name())
			}
		}
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) > maxFiles {
		names = names[:maxFiles]
	}
	paths := make([]string, 0, len(names))
	for _, name := range names {
		paths = append(paths, byName[name])
	}
	return paths
}

// applySystemdUnitFile reads a bounded unit or drop-in file and ONLY extracts
// User, NoNewPrivileges, ProtectSystem, and PrivateTmp under [Service].
// All other directives (including Environment=, EnvironmentFile=, ExecStart=) are skipped untouched.
func applySystemdUnitFile(path string, dst *systemdServiceHardening) bool {
	data, err := readDeepHardeningFile(path, maxSystemdUnitReadBytes)
	if err != nil {
		return false
	}

	section := ""
	inContinuation := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 4096), int(maxSystemdUnitReadBytes))

	for sc.Scan() {
		raw := strings.TrimRight(sc.Text(), "\r")
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if inContinuation {
			inContinuation = strings.HasSuffix(trimmed, `\`)
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			continue
		}
		if !strings.EqualFold(section, "Service") {
			inContinuation = strings.HasSuffix(trimmed, `\`)
			continue
		}
		eq := strings.IndexByte(trimmed, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(trimmed[:eq])
		// Only inspect the four safe hardening directives; immediately skip Environment= etc.
		switch {
		case strings.EqualFold(key, "User"):
			dst.User = strings.TrimSpace(trimmed[eq+1:])
		case strings.EqualFold(key, "NoNewPrivileges"):
			dst.NoNewPrivileges = strings.TrimSpace(trimmed[eq+1:])
		case strings.EqualFold(key, "ProtectSystem"):
			dst.ProtectSystem = strings.TrimSpace(trimmed[eq+1:])
		case strings.EqualFold(key, "PrivateTmp"):
			dst.PrivateTmp = strings.TrimSpace(trimmed[eq+1:])
		default:
			inContinuation = strings.HasSuffix(trimmed, `\`)
		}
	}
	return true
}

func isSystemdTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "yes", "true", "1", "on", "y", "t":
		return true
	default:
		return false
	}
}

func isSystemdProtectSystemEnabled(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "strict", "full", "yes", "true", "1", "on":
		return true
	default:
		return false
	}
}

func isSystemdPrivateTmpEnabled(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "yes", "true", "1", "on", "y", "t", "disconnected":
		return true
	default:
		return false
	}
}

func isPublicOrWildcardListener(p model.ProcessInfo) bool {
	for _, b := range p.ListeningBindings {
		host, _, err := net.SplitHostPort(strings.TrimSpace(b))
		if err != nil {
			continue
		}
		if host == "" || host == "0.0.0.0" || host == "::" || host == "*" {
			return true
		}
		ip := net.ParseIP(host)
		if ip == nil {
			continue
		}
		if ip.IsUnspecified() {
			return true
		}
		if !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() {
			return true
		}
	}
	return strings.EqualFold(strings.TrimSpace(p.Exposure), "internet")
}
