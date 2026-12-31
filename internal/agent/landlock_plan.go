package agent

import (
	"errors"
	"fmt"
	"os"
	pathpkg "path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

const (
	// LandlockModeAuto enables Linux Landlock on supported kernels (5.13+) and
	// degrades gracefully with a warning on older kernels or non-Linux systems.
	LandlockModeAuto = "auto"
	// LandlockModeStrict requires Linux Landlock enforcement and fails closed
	// if unavailable on the current OS or kernel.
	LandlockModeStrict = "strict"
	// LandlockModeOff skips Linux kernel Landlock installation while keeping the
	// in-process sensitive-path guard active.
	LandlockModeOff = "off"
)

// ErrLandlockUnsupported is returned in strict mode when Landlock LSM cannot be
// enabled on the current OS or kernel.
var ErrLandlockUnsupported = errors.New("landlock LSM is not supported on this OS or kernel")

// LandlockConfig controls Linux Landlock LSM read-only filesystem scoping.
type LandlockConfig struct {
	Mode      string   `yaml:"mode,omitempty"`
	AllowRead []string `yaml:"allow_read,omitempty"`
}

// LandlockOptions supplies runtime paths needed when constructing the kernel ruleset.
type LandlockOptions struct {
	ConfigPath string   // Optional --config file path
	EnrollDir  string   // Effective enroll_dir when --enroll-token or --enroll-dir is active
	ScanImage  string   // Optional --scan-image target (auto-allows dir:<path>)
	HostEtcDir string   // Optional KARON_HOST_ETC override (falls back to env when empty)
	ExtraRead  []string // Optional additional read-only paths
}

// LandlockRulePlan is the deterministic, OS-independent set of filesystem paths
// to allow under Landlock before installing kernel rules.
type LandlockRulePlan struct {
	Mode          string
	ReadOnlyPaths []string
	ReadWriteDirs []string
	RejectedPaths []string
}

// LandlockResult summarizes the outcome of ApplyLandlock for startup logs and tests.
type LandlockResult struct {
	Mode       string
	Active     bool
	ABIVersion int
	ReadRules  int
	WriteRules int
	Skipped    bool
	Degraded   bool
	Reason     string
}

// defaultLandlockReadRoots defines the minimal system and application roots
// needed for read-only discovery. It intentionally excludes /, /etc, /home, and /root.
var defaultLandlockReadRoots = []string{
	"/proc",
	"/sys",
	"/usr",
	"/lib",
	"/lib64",
	"/bin",
	"/sbin",
	"/opt",
	"/srv",
	"/var/www",
	"/app",
	"/var/lib/dpkg",
	"/var/lib/rpm",
	"/var/lib/apk",
	"/var/lib/karon",
	"/run/secrets/kubernetes.io",
	"/var/run/secrets/kubernetes.io",
	"/dev/null",
	"/dev/urandom",
}

// safeEtcRelSubpaths enumerates explicit read-only /etc subpaths so karon-agent
// never grants blanket /etc access (excluding /etc/shadow, /etc/gshadow, /etc/sudoers).
var safeEtcRelSubpaths = []string{
	"os-release",
	"redhat-release",
	"debian_version",
	"alpine-release",
	"ssl",
	"pki",
	"ca-certificates",
	"resolv.conf",
	"hosts",
	"nsswitch.conf",
	"passwd",
	"ssh/sshd_config",
	"ssh/sshd_config.d",
	"swanctl/swanctl.conf",
	"swanctl/conf.d",
	"ipsec.conf",
	"systemd",
	"nginx",
	"apache2",
	"httpd",
	"haproxy",
	"karon",
}

// NormalizeLandlockMode validates and normalizes a Landlock mode value.
// Empty input defaults to "auto".
func NormalizeLandlockMode(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	switch mode {
	case "", LandlockModeAuto:
		return LandlockModeAuto, nil
	case LandlockModeStrict, LandlockModeOff:
		return mode, nil
	default:
		return "", fmt.Errorf("invalid landlock mode %q: must be auto, strict, or off", raw)
	}
}

// ParseAllowReadCSV parses a comma-separated list of extra read-only paths.
func ParseAllowReadCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return splitTrimCSV(raw)
}

// MergeAllowRead combines multiple allow-read path slices in order, deduplicating
// cleaned entries while preserving deterministic ordering.
func MergeAllowRead(lists ...[]string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, list := range lists {
		for _, item := range list {
			cleaned := normalizeGuardPath(item)
			if cleaned == "" || cleaned == "." {
				continue
			}
			if !seen[cleaned] {
				seen[cleaned] = true
				out = append(out, cleaned)
			}
		}
	}
	return out
}

// PrepareLandlockWriteDirs ensures explicitly configured operational write
// directories (spool_dir and enroll_dir) exist with 0700 permissions before
// landlock_restrict_self is called, because Landlock rules require an existing FD.
func PrepareLandlockWriteDirs(spoolDir, enrollDir string) error {
	for _, raw := range []string{spoolDir, enrollDir} {
		dir := strings.TrimSpace(raw)
		if dir == "" {
			continue
		}
		cleaned := normalizeGuardPath(dir)
		if !isAbsolutePlanPath(cleaned) || isLandlockPathDenied(cleaned) {
			return fmt.Errorf("refusing to prepare relative or denied path %q for write access", dir)
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create write dir %q: %w", dir, err)
		}
	}
	return nil
}

// BuildLandlockPlan constructs the deterministic read-only and bounded read-write
// path lists for karon-agent, enforcing the sensitive-path deny invariant even if
// sensitive paths are supplied in landlock.allow_read.
func BuildLandlockPlan(cfg *Config, opts LandlockOptions) (LandlockRulePlan, error) {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	mode, err := NormalizeLandlockMode(cfg.Landlock.Mode)
	if err != nil {
		return LandlockRulePlan{}, err
	}

	plan := LandlockRulePlan{Mode: mode}
	roSeen := make(map[string]bool)
	rwSeen := make(map[string]bool)
	rejSeen := make(map[string]bool)

	addReadOnly := func(raw string, recordReject bool) {
		cleaned := normalizeGuardPath(raw)
		if cleaned == "" || cleaned == "." {
			return
		}
		if !isAbsolutePlanPath(cleaned) || isLandlockPathDenied(cleaned) {
			if recordReject && !rejSeen[cleaned] {
				rejSeen[cleaned] = true
				plan.RejectedPaths = append(plan.RejectedPaths, cleaned)
			}
			return
		}
		if !roSeen[cleaned] {
			roSeen[cleaned] = true
			plan.ReadOnlyPaths = append(plan.ReadOnlyPaths, cleaned)
		}
	}

	addReadWrite := func(raw string) {
		cleaned := normalizeGuardPath(raw)
		if cleaned == "" || cleaned == "." {
			return
		}
		if !isAbsolutePlanPath(cleaned) || isLandlockPathDenied(cleaned) {
			if !rejSeen[cleaned] {
				rejSeen[cleaned] = true
				plan.RejectedPaths = append(plan.RejectedPaths, cleaned)
			}
			return
		}
		if !rwSeen[cleaned] {
			rwSeen[cleaned] = true
			plan.ReadWriteDirs = append(plan.ReadWriteDirs, cleaned)
		}
	}

	// 1. Minimal read-only system and runtime inspection roots.
	for _, root := range defaultLandlockReadRoots {
		addReadOnly(root, false)
	}

	// 2. Explicit safe /etc subpaths (never blanket /etc), existing SSH .pub host keys,
	// and individual existing regular ipsec.d/*.conf files.
	for _, sub := range safeEtcRelSubpaths {
		addReadOnly(pathpkg.Join("/etc", sub), false)
	}
	addSafeSSHHostPubKeys("/etc", addReadOnly)
	addSafeIPsecConfFiles("/etc", addReadOnly)

	// 3. Host /etc mount for Kubernetes DaemonSets (same explicit safe subpaths only).
	hostEtc := strings.TrimSpace(opts.HostEtcDir)
	if hostEtc == "" {
		hostEtc = strings.TrimSpace(os.Getenv("KARON_HOST_ETC"))
	}
	if cleanHostEtc := normalizeGuardPath(hostEtc); isAbsolutePlanPath(cleanHostEtc) && cleanHostEtc != "/" {
		for _, sub := range safeEtcRelSubpaths {
			addReadOnly(pathpkg.Join(cleanHostEtc, sub), false)
		}
		addSafeSSHHostPubKeys(hostEtc, addReadOnly)
		addSafeIPsecConfFiles(hostEtc, addReadOnly)
		// Allow sibling host package DBs (e.g. /host/var/lib/dpkg and /host/lib/apk) when mounted.
		if hostRoot := pathpkg.Dir(cleanHostEtc); hostRoot != "/" && hostRoot != "." {
			addReadOnly(pathpkg.Join(hostRoot, "var/lib/dpkg"), false)
			addReadOnly(pathpkg.Join(hostRoot, "lib/apk"), false)
		}
	}

	// 4. Configured read-only inputs: config file, TLS certs, syft binary, app_mappings, --scan-image dir.
	if cfgPath := resolveOptionalInputPath(opts.ConfigPath); cfgPath != "" {
		addReadOnly(cfgPath, true)
	}
	for _, tlsPath := range []string{cfg.TLS.CACert, cfg.TLS.ClientCert, cfg.TLS.ClientKey} {
		if resolvedTLS := resolveOptionalInputPath(tlsPath); resolvedTLS != "" {
			addReadOnly(resolvedTLS, true)
		}
	}
	if cleanSyft := normalizeGuardPath(cfg.Scan.SyftPath); isAbsolutePlanPath(cleanSyft) {
		addReadOnly(cleanSyft, true)
	}
	for _, m := range cfg.AppMappings {
		if strings.TrimSpace(m.PathPrefix) != "" {
			addReadOnly(m.PathPrefix, true)
		}
	}
	if dirTarget := extractScanImageDirTarget(opts.ScanImage); dirTarget != "" {
		addReadOnly(dirTarget, true)
	}

	// 5. Operator-supplied read-only allowlist entries (filtered through deny invariant).
	for _, extra := range cfg.Landlock.AllowRead {
		addReadOnly(extra, true)
	}
	for _, extra := range opts.ExtraRead {
		addReadOnly(extra, true)
	}

	// 6. Bounded read-write access ONLY for explicitly configured spool_dir and enroll_dir.
	if strings.TrimSpace(cfg.SpoolDir) != "" {
		addReadWrite(cfg.SpoolDir)
	}
	if strings.TrimSpace(opts.EnrollDir) != "" {
		addReadWrite(opts.EnrollDir)
	}

	return plan, nil
}

// isAbsolutePlanPath verifies cleaned is an absolute path so relative traversal
// tokens (e.g. "..", "../..", "./etc/shadow", "shadow") can never enter a
// Landlock rule plan. On Linux, only POSIX "/" absolute paths are accepted.
// On Windows, both POSIX "/" plan paths and native drive-qualified paths
// (e.g. "C:/ProgramData/karon/spool") are accepted for cross-platform plan
// construction and PrepareLandlockWriteDirs.
func isAbsolutePlanPath(cleaned string) bool {
	return isAbsolutePlanPathForOS(cleaned, runtime.GOOS)
}

func isAbsolutePlanPathForOS(cleaned, goos string) bool {
	if strings.HasPrefix(cleaned, "/") {
		return true
	}
	if goos == "windows" {
		return isWindowsAbsSlashPath(cleaned)
	}
	return false
}

// isWindowsAbsSlashPath reports whether a slash-normalized, path.Clean-ed path
// is an absolute Windows drive-qualified path beneath a drive root (e.g.
// "C:/Users/runner/spool"). Bare drive letters ("C:"), drive-relative paths
// ("C:foo"), and bare drive roots ("C:/") return false.
func isWindowsAbsSlashPath(cleaned string) bool {
	if len(cleaned) < 4 {
		return false
	}
	drive := cleaned[0]
	isLetter := (drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z')
	return isLetter && cleaned[1] == ':' && cleaned[2] == '/'
}

// resolveOptionalInputPath resolves an optional relative config or TLS path
// against the current working directory so it can be validated as an absolute path.
func resolveOptionalInputPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	cleaned := normalizeGuardPath(trimmed)
	if isAbsolutePlanPath(cleaned) {
		return cleaned
	}
	if abs, err := filepath.Abs(trimmed); err == nil {
		return normalizeGuardPath(abs)
	}
	return cleaned
}

// isLandlockPathDenied enforces the non-negotiable Landlock deny invariant:
// never grant relative paths, blanket /, /etc, /home, or /root, sensitive
// credential parent directories (.aws, .kube, .ssh, .gnupg, /etc/ssh, /etc/swanctl, /etc/ipsec.d),
// or sensitive credential/shadow/sudoer files even if requested via allow_read.
func isLandlockPathDenied(cleaned string) bool {
	if cleaned == "" || cleaned == "." || cleaned == "/" || !isAbsolutePlanPath(cleaned) {
		return true
	}
	lower := strings.ToLower(cleaned)
	switch lower {
	case "/etc", "/home", "/root":
		return true
	}
	segs := splitNonEmptyPathSegments(lower)
	for _, seg := range segs {
		// Landlock directory rules apply recursively to descendants, so sensitive
		// credential parent directories must always be denied.
		if seg == ".aws" || seg == ".kube" || seg == ".ssh" || seg == ".gnupg" {
			return true
		}
	}
	// Deny /etc/ssh, /etc/swanctl, and /etc/ipsec.d (or <host_etc>/{ssh,swanctl,ipsec.d})
	// as directory rules so private keys and IPsec key stores are never exposed recursively,
	// while preserving explicit sshd_config(.d), ssh_host_*_key.pub, swanctl.conf,
	// swanctl/conf.d, and ipsec.d/*.conf rules.
	if len(segs) >= 2 && segs[len(segs)-2] == "etc" &&
		(segs[len(segs)-1] == "ssh" || segs[len(segs)-1] == "swanctl" || segs[len(segs)-1] == "ipsec.d") {
		return true
	}
	return IsSensitivePathBlocked(cleaned)
}

const (
	maxLandlockSSHPubKeys     = 16
	maxLandlockIPsecConfFiles = 64
)

// addSafeSSHHostPubKeys glob-expands existing <etcRoot>/ssh/ssh_host_*_key.pub files
// into ReadOnlyPaths without ever granting directory access to <etcRoot>/ssh.
func addSafeSSHHostPubKeys(etcRoot string, addReadOnly func(string, bool)) {
	pattern := filepath.Join(etcRoot, "ssh", "ssh_host_*_key.pub")
	matches, err := filepath.Glob(pattern)
	if err != nil || len(matches) == 0 {
		return
	}
	sort.Strings(matches)
	added := 0
	for _, match := range matches {
		if added >= maxLandlockSSHPubKeys {
			break
		}
		base := strings.ToLower(filepath.Base(match))
		if !strings.HasPrefix(base, "ssh_host_") || !strings.HasSuffix(base, "_key.pub") {
			continue
		}
		st, err := os.Stat(match)
		if err != nil || st.IsDir() {
			continue
		}
		if resolved, rerr := filepath.EvalSymlinks(match); rerr == nil {
			cleanResolved := normalizeGuardPath(resolved)
			if IsSensitivePathBlocked(cleanResolved) || isLandlockPathDenied(cleanResolved) {
				continue
			}
		}
		addReadOnly(match, false)
		added++
	}
}

// addSafeIPsecConfFiles glob-expands existing regular <etcRoot>/ipsec.d/*.conf
// files into ReadOnlyPaths without ever granting directory access to
// <etcRoot>/ipsec.d (which also contains private/ key material and secrets).
func addSafeIPsecConfFiles(etcRoot string, addReadOnly func(string, bool)) {
	pattern := filepath.Join(etcRoot, "ipsec.d", "*.conf")
	matches, err := filepath.Glob(pattern)
	if err != nil || len(matches) == 0 {
		return
	}
	sort.Strings(matches)
	added := 0
	for _, match := range matches {
		if added >= maxLandlockIPsecConfFiles {
			break
		}
		if !isSafeLandlockIPsecConfFile(match) {
			continue
		}
		addReadOnly(match, false)
		added++
	}
}

func isSafeLandlockIPsecConfFile(match string) bool {
	base := strings.ToLower(filepath.Base(match))
	if !strings.HasSuffix(base, ".conf") {
		return false
	}
	// Use Lstat to skip symlinks, subdirectories, FIFOs, sockets, and device nodes.
	linfo, err := os.Lstat(match)
	if err != nil || !linfo.Mode().IsRegular() {
		return false
	}
	cleanMatch := normalizeGuardPath(match)
	if IsSensitivePathBlocked(cleanMatch) || isLandlockPathDenied(cleanMatch) {
		return false
	}
	resolved, err := filepath.EvalSymlinks(match)
	if err != nil {
		return false
	}
	cleanResolved := normalizeGuardPath(resolved)
	return !IsSensitivePathBlocked(cleanResolved) && !isLandlockPathDenied(cleanResolved)
}

func extractScanImageDirTarget(scanImage string) string {
	ref := strings.TrimSpace(scanImage)
	if ref == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(ref), "dir:") {
		return resolveOptionalInputPath(ref[4:])
	}
	if st, err := os.Stat(ref); err == nil && st.IsDir() {
		return resolveOptionalInputPath(ref)
	}
	return ""
}
