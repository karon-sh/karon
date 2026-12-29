package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

const (
	maxIISConfigReadBytes    int64 = 1 << 20   // 1 MiB cap for web.config / applicationHost.config
	maxSSHDConfigReadBytes   int64 = 256 << 10 // 256 KiB cap per sshd_config / drop-in file
	maxSSHDConfigFiles             = 64        // max total files opened during sshd_config parsing
	maxSSHDIncludeDepth            = 2         // max Include nesting depth (0=main, 1, 2)
	maxSystemdUnitReadBytes  int64 = 256 << 10 // 256 KiB cap per systemd unit / drop-in file
	maxSystemdDropInFiles          = 64        // max drop-in files per systemd unit
	maxProcCgroupReadBytes   int64 = 64 << 10  // 64 KiB cap for /proc/<pid>/cgroup
	maxProcCommReadBytes     int64 = 4 << 10   // 4 KiB cap for /proc/<pid>/comm
	schannelRegQueryTimeout        = 2 * time.Second
	iisSSLFlagDisableLegacy        = uint64(0x20)
)

var defaultSystemdUnitDirs = []string{
	"/etc/systemd/system",
	"/run/systemd/system",
	"/usr/lib/systemd/system",
	"/lib/systemd/system",
}

// SchannelProtocolState captures the Windows SCHANNEL registry configuration for a TLS
// server protocol key (e.g. SCHANNEL\Protocols\TLS 1.0\Server).
type SchannelProtocolState struct {
	Enabled           *bool // nil when registry value is unset
	DisabledByDefault *bool // nil when registry value is unset
}

// DeepHardeningOptions configures strictly read-only Windows IIS and Linux service deep
// hardening checks. Zero values select safe OS-native defaults.
type DeepHardeningOptions struct {
	// IISConfigPath overrides %WINDIR%\System32\inetsrv\config\applicationHost.config.
	IISConfigPath string

	// ReadSchannelProtocol overrides Windows SCHANNEL registry probing for protocol names
	// such as "TLS 1.0" and "TLS 1.1". Returns (state, keyPresent, err).
	ReadSchannelProtocol func(protocol string) (SchannelProtocolState, bool, error)

	// SSHDConfigPath overrides /etc/ssh/sshd_config when non-empty.
	SSHDConfigPath string

	// ProcRoot overrides /proc for reading <pid>/cgroup and <pid>/comm.
	ProcRoot string

	// SystemdUnitDirs overrides standard systemd unit directories (highest to lowest priority).
	SystemdUnitDirs []string

	// SystemdUnitPaths optionally maps unit name (e.g. "api.service") directly to a unit file path.
	SystemdUnitPaths map[string]string
}

// AuditDeepHardening performs strictly read-only deep configuration hardening checks for
// Windows IIS (web.config customErrors, applicationHost.config AppPool identity, SCHANNEL +
// HTTPS binding sslFlags) and Linux services (sshd_config, systemd unit sandboxing).
func AuditDeepHardening(host model.HostInfo, procs []model.ProcessInfo, opts DeepHardeningOptions) []model.SecurityFinding {
	var findings []model.SecurityFinding
	seen := map[string]bool{}
	add := func(f model.SecurityFinding) {
		key := fmt.Sprintf("%s|%d|%s|%s", f.CheckID, f.PID, f.AppName, f.Title)
		if seen[key] {
			return
		}
		seen[key] = true
		findings = append(findings, f)
	}

	// Lazily loaded per-sweep caches so 500+ process sweeps stay well within CPU/RAM budgets.
	var (
		appHostLoaded bool
		appHostCfg    *iisAppHostHardeningConfig
		schannelReady bool
		schannelRes   schannelAuditSummary
		webCfgCache   = map[string]webConfigCustomErrorsResult{}
		sshdCache     = map[string]sshdEffectiveConfig{}
		systemdCache  = map[string]*systemdServiceHardening{}
	)

	loadAppHost := func() *iisAppHostHardeningConfig {
		if appHostLoaded {
			return appHostCfg
		}
		appHostLoaded = true
		cfgPath := opts.IISConfigPath
		if cfgPath == "" && runtime.GOOS == "windows" {
			windir := os.Getenv("WINDIR")
			if windir == "" {
				windir = `C:\Windows`
			}
			cfgPath = filepath.Join(windir, "System32", "inetsrv", "config", "applicationHost.config")
		}
		if cfgPath == "" {
			return nil
		}
		appHostCfg = parseIISAppHostHardeningConfig(cfgPath)
		return appHostCfg
	}

	loadSchannel := func() schannelAuditSummary {
		if schannelReady {
			return schannelRes
		}
		schannelReady = true
		reader := opts.ReadSchannelProtocol
		if reader == nil && runtime.GOOS == "windows" {
			reader = readWindowsSchannelProtocol
		}
		if reader == nil {
			return schannelRes
		}
		schannelRes = evaluateSchannelProtocols(reader)
		return schannelRes
	}

	for _, p := range procs {
		// --- Windows IIS Deep Hardening Checks ---
		if isIISProcess(p) {
			// 1. iis-custom-errors-off (MEDIUM)
			if p.ServedDir != "" {
				res, ok := webCfgCache[p.ServedDir]
				if !ok {
					res = inspectIISWebConfigCustomErrors(p.ServedDir)
					webCfgCache[p.ServedDir] = res
				}
				if res.CustomErrorsOff {
					add(model.SecurityFinding{
						CheckID:     "iis-custom-errors-off",
						Severity:    "MEDIUM",
						Title:       fmt.Sprintf("IIS web.config has customErrors disabled (mode=\"Off\") for %s", firstStr(p.AppName, p.Entrypoint, p.Name)),
						Detail:      fmt.Sprintf("PID %d (%s) serving %s configures <customErrors mode=\"Off\"> in %s, exposing full ASP.NET stack traces and internal application details to remote callers.", p.PID, p.Name, p.ServedDir, res.FileName),
						Remediation: "Set <customErrors mode=\"RemoteOnly\" /> or <customErrors mode=\"On\" /> in web.config to prevent leaking stack traces and internal paths.",
						PID:         p.PID,
						ProcessName: p.Name,
						AppName:     p.AppName,
						ServedDir:   p.ServedDir,
					})
				}
			}

			cfg := loadAppHost()
			poolName := resolveIISWorkerAppPool(p)

			// 2. iis-elevated-apppool (HIGH)
			if cfg != nil && poolName != "" {
				if idType, userName, elevated, reason := cfg.resolveAppPoolIdentity(poolName); elevated {
					add(model.SecurityFinding{
						CheckID:     "iis-elevated-apppool",
						Severity:    "HIGH",
						Title:       fmt.Sprintf("IIS Application Pool %q runs with elevated identity (%s)", poolName, reason),
						Detail:      fmt.Sprintf("PID %d (%s) runs under IIS Application Pool %q configured with identityType=%q%s in applicationHost.config — web application compromise yields elevated host/domain privileges.", p.PID, p.Name, poolName, idType, formatOptionalUser(userName)),
						Remediation: "Configure the IIS Application Pool processModel identityType to ApplicationPoolIdentity (least-privilege virtual account) instead of LocalSystem or privileged accounts.",
						PID:         p.PID,
						ProcessName: p.Name,
						AppName:     p.AppName,
						ServedDir:   p.ServedDir,
					})
				}
			}

			// 3. iis-weak-tls-schannel (HIGH)
			sc := loadSchannel()
			var httpsBindings []iisHTTPSBindingInfo
			if cfg != nil {
				httpsBindings = cfg.httpsBindingsForPool(poolName)
			}
			if weak, reason := evaluateIISWeakTLS(sc, httpsBindings); weak {
				add(model.SecurityFinding{
					CheckID:     "iis-weak-tls-schannel",
					Severity:    "HIGH",
					Title:       fmt.Sprintf("IIS / Windows SCHANNEL allows deprecated TLS 1.0/1.1 for %s", firstStr(poolName, p.AppName, p.Name)),
					Detail:      fmt.Sprintf("PID %d (%s) is exposed to deprecated TLS 1.0/1.1 protocols: %s.", p.PID, p.Name, reason),
					Remediation: "Disable TLS 1.0 and TLS 1.1 in Windows SCHANNEL registry (Enabled=0, DisabledByDefault=1) and set DisableLegacyTLS (sslFlags bit 0x20) on IIS HTTPS bindings.",
					PID:         p.PID,
					ProcessName: p.Name,
					AppName:     p.AppName,
					ServedDir:   p.ServedDir,
				})
			}
		}

		// --- Linux OpenSSH Daemon Deep Hardening Check ---
		if isSSHDProcess(p) {
			cfgPath := resolveSSHDConfigPath(p, opts)
			if cfgPath != "" {
				eff, ok := sshdCache[cfgPath]
				if !ok {
					eff = parseSSHDConfig(cfgPath)
					sshdCache[cfgPath] = eff
				}
				if eff.Loaded {
					if strings.EqualFold(eff.PermitRootLogin, "yes") {
						add(model.SecurityFinding{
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
					if strings.EqualFold(eff.PasswordAuthentication, "yes") {
						exp := sshdListenerExposure(p, eff)
						if exp != "" && exp != "loopback" && exp != "none" {
							add(model.SecurityFinding{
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
					}
				}
			}
		}

		// --- Linux systemd Service Unit Hardening Check ---
		if p.PID > 0 && (opts.ProcRoot != "" || runtime.GOOS == "linux") {
			unitName := resolveSystemdServiceUnit(p, opts.ProcRoot)
			if unitName != "" {
				svcCfg, cached := systemdCache[unitName]
				if !cached {
					svcCfg = loadSystemdServiceHardening(unitName, opts)
					systemdCache[unitName] = svcCfg
				}
				if svcCfg != nil && svcCfg.Found {
					missing := svcCfg.missingSandboxing()
					if len(missing) > 0 {
						sev := "MEDIUM"
						title := fmt.Sprintf("Systemd service %s missing sandboxing directives (%s)", unitName, strings.Join(missing, ", "))
						detail := fmt.Sprintf("PID %d (%s) managed by systemd unit %s (%s) omits sandboxing directives: %s.", p.PID, p.Name, unitName, svcCfg.PrimaryPath, strings.Join(missing, ", "))
						if svcCfg.isExplicitRoot() && isPublicOrWildcardListener(p) {
							sev = "HIGH"
							title = fmt.Sprintf("Systemd service %s runs as explicit User=root on public/wildcard listener without sandboxing", unitName)
							detail = fmt.Sprintf("PID %d (%s) managed by systemd unit %s (%s) explicitly sets User=%s on a public/wildcard network listener while missing sandboxing directives: %s.", p.PID, p.Name, unitName, svcCfg.PrimaryPath, svcCfg.User, strings.Join(missing, ", "))
						}
						add(model.SecurityFinding{
							CheckID:     "linux-systemd-hardening",
							Severity:    sev,
							Title:       title,
							Detail:      detail,
							Remediation: "Configure a dedicated non-root User= and enable NoNewPrivileges=yes, ProtectSystem=strict, and PrivateTmp=yes under [Service] via a systemd drop-in override.",
							PID:         p.PID,
							ProcessName: p.Name,
							AppName:     p.AppName,
							ServedDir:   p.ServedDir,
						})
					}
				}
			}
		}
	}

	return findings
}

// --- Bounded Read Helper ---

var errFileTooLarge = errors.New("file exceeds safety size cap")

func readDeepHardeningFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, fmt.Errorf("path %s is a directory", path)
	}
	if st.Size() > maxBytes {
		return nil, errFileTooLarge
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errFileTooLarge
	}
	return data, nil
}

// --- Windows IIS Helpers ---

func isIISProcess(p model.ProcessInfo) bool {
	baseName := strings.ToLower(crossPlatformBase(p.Name))
	if baseName == "w3wp.exe" || baseName == "w3wp" {
		return true
	}
	exeBase := strings.ToLower(crossPlatformBase(p.Exe))
	if exeBase == "w3wp.exe" || exeBase == "w3wp" {
		return true
	}
	if strings.Contains(strings.ToLower(p.Framework), "iis") {
		return true
	}
	if strings.Contains(strings.ToLower(p.RuntimeDetail), "iis apppool") {
		return true
	}
	return false
}

func crossPlatformBase(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	normalized := strings.ReplaceAll(p, "\\", "/")
	if idx := strings.LastIndex(normalized, "/"); idx >= 0 {
		return normalized[idx+1:]
	}
	return normalized
}

type webConfigCustomErrorsResult struct {
	CustomErrorsOff bool
	FileName        string
}

func inspectIISWebConfigCustomErrors(servedDir string) webConfigCustomErrorsResult {
	for _, name := range []string{"web.config", "Web.config"} {
		fullPath := filepath.Join(servedDir, name)
		data, err := readDeepHardeningFile(fullPath, maxIISConfigReadBytes)
		if err != nil {
			continue
		}
		if parseWebConfigCustomErrorsOff(data) {
			return webConfigCustomErrorsResult{CustomErrorsOff: true, FileName: name}
		}
		return webConfigCustomErrorsResult{CustomErrorsOff: false, FileName: name}
	}
	return webConfigCustomErrorsResult{}
}

// parseWebConfigCustomErrorsOff streams XML tokens with Strict=false, skipping XML comments
// and completely bypassing <connectionStrings> and <appSettings> subtrees so secrets are never
// retained, inspected, or logged.
func parseWebConfigCustomErrorsOff(data []byte) bool {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false
	dec.Entity = xml.HTMLEntity
	dec.CharsetReader = func(_ string, input io.Reader) (io.Reader, error) {
		return input, nil
	}

	skipDepth := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			local := strings.ToLower(t.Name.Local)
			if skipDepth > 0 {
				skipDepth++
				continue
			}
			if local == "connectionstrings" || local == "appsettings" {
				skipDepth = 1
				continue
			}
			if local == "customerrors" {
				for _, attr := range t.Attr {
					if strings.EqualFold(attr.Name.Local, "mode") &&
						strings.EqualFold(strings.TrimSpace(attr.Value), "off") {
						return true
					}
				}
			}
		case xml.EndElement:
			if skipDepth > 0 {
				skipDepth--
			}
		}
	}
}

type iisProcessModelXML struct {
	IdentityType string `xml:"identityType,attr"`
	UserName     string `xml:"userName,attr"`
	// password attribute intentionally omitted so credentials are never parsed or retained.
}

type iisAppPoolPolicy struct {
	Name         string
	IdentityType string
	UserName     string
}

type iisHTTPSBindingInfo struct {
	SiteName           string
	BindingInformation string
	SSLFlagsRaw        string
	SSLFlags           uint64
	SSLFlagsValid      bool
	AppPools           []string
}

type iisAppHostHardeningConfig struct {
	DefaultIdentityType string
	DefaultUserName     string
	Pools               map[string]iisAppPoolPolicy // lowercase pool name -> policy
	HTTPSBindings       []iisHTTPSBindingInfo
}

func parseIISAppHostHardeningConfig(configPath string) *iisAppHostHardeningConfig {
	data, err := readDeepHardeningFile(configPath, maxIISConfigReadBytes)
	if err != nil {
		return nil
	}
	return parseIISAppHostHardeningConfigBytes(data)
}

func parseIISAppHostHardeningConfigBytes(data []byte) *iisAppHostHardeningConfig {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})

	var doc struct {
		AppHost struct {
			AppPools struct {
				Defaults struct {
					ProcessModel iisProcessModelXML `xml:"processModel"`
				} `xml:"applicationPoolDefaults"`
				Adds []struct {
					Name         string             `xml:"name,attr"`
					ProcessModel iisProcessModelXML `xml:"processModel"`
				} `xml:"add"`
			} `xml:"applicationPools"`
			Sites struct {
				SiteList []struct {
					Name     string `xml:"name,attr"`
					Bindings struct {
						List []struct {
							Protocol           string `xml:"protocol,attr"`
							BindingInformation string `xml:"bindingInformation,attr"`
							SSLFlags           string `xml:"sslFlags,attr"`
						} `xml:"binding"`
					} `xml:"bindings"`
					Applications []struct {
						Path    string `xml:"path,attr"`
						AppPool string `xml:"applicationPool,attr"`
					} `xml:"application"`
				} `xml:"site"`
			} `xml:"sites"`
		} `xml:"system.applicationHost"`
	}

	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false
	dec.Entity = xml.HTMLEntity
	dec.CharsetReader = func(_ string, input io.Reader) (io.Reader, error) {
		return input, nil
	}
	if err := dec.Decode(&doc); err != nil {
		return nil
	}

	cfg := &iisAppHostHardeningConfig{
		DefaultIdentityType: normalizeIISIdentityType(doc.AppHost.AppPools.Defaults.ProcessModel.IdentityType),
		DefaultUserName:     strings.TrimSpace(doc.AppHost.AppPools.Defaults.ProcessModel.UserName),
		Pools:               map[string]iisAppPoolPolicy{},
	}

	for _, ap := range doc.AppHost.AppPools.Adds {
		name := strings.TrimSpace(ap.Name)
		if name == "" {
			continue
		}
		cfg.Pools[strings.ToLower(name)] = iisAppPoolPolicy{
			Name:         name,
			IdentityType: normalizeIISIdentityType(ap.ProcessModel.IdentityType),
			UserName:     strings.TrimSpace(ap.ProcessModel.UserName),
		}
	}

	for _, site := range doc.AppHost.Sites.SiteList {
		poolSet := map[string]bool{}
		var sitePools []string
		for _, app := range site.Applications {
			pool := strings.TrimSpace(app.AppPool)
			if pool == "" {
				pool = "DefaultAppPool"
			}
			key := strings.ToLower(pool)
			if !poolSet[key] {
				poolSet[key] = true
				sitePools = append(sitePools, key)
			}
		}
		for _, b := range site.Bindings.List {
			if !strings.EqualFold(strings.TrimSpace(b.Protocol), "https") {
				continue
			}
			flags, ok := parseIISSSLFlags(b.SSLFlags)
			cfg.HTTPSBindings = append(cfg.HTTPSBindings, iisHTTPSBindingInfo{
				SiteName:           site.Name,
				BindingInformation: strings.TrimSpace(b.BindingInformation),
				SSLFlagsRaw:        strings.TrimSpace(b.SSLFlags),
				SSLFlags:           flags,
				SSLFlagsValid:      ok,
				AppPools:           sitePools,
			})
		}
	}

	return cfg
}

func normalizeIISIdentityType(raw string) string {
	v := strings.TrimSpace(raw)
	switch strings.ToLower(v) {
	case "":
		return ""
	case "0", "localsystem":
		return "LocalSystem"
	case "1", "localservice":
		return "LocalService"
	case "2", "networkservice":
		return "NetworkService"
	case "3", "specificuser":
		return "SpecificUser"
	case "4", "applicationpoolidentity":
		return "ApplicationPoolIdentity"
	default:
		return v
	}
}

func (c *iisAppHostHardeningConfig) resolveAppPoolIdentity(poolName string) (identityType, userName string, elevated bool, reason string) {
	if c == nil {
		return "", "", false, ""
	}
	effType := c.DefaultIdentityType
	effUser := c.DefaultUserName
	if effType == "" {
		effType = "ApplicationPoolIdentity"
	}

	pool, exists := c.Pools[strings.ToLower(strings.TrimSpace(poolName))]
	if exists {
		if pool.IdentityType != "" {
			effType = pool.IdentityType
			if !strings.EqualFold(effType, "SpecificUser") {
				effUser = ""
			} else if pool.UserName != "" {
				effUser = pool.UserName
			}
		} else if pool.UserName != "" {
			effUser = pool.UserName
		}
	} else if c.DefaultIdentityType == "" {
		// Pool not present in applicationHost.config and no explicit default set.
		return "", "", false, ""
	}

	switch strings.ToLower(effType) {
	case "localsystem":
		return effType, "", true, "LocalSystem"
	case "administrator":
		return effType, effUser, true, "Administrator"
	case "specificuser":
		if isPrivilegedWindowsAccount(effUser) {
			return effType, effUser, true, fmt.Sprintf("privileged SpecificUser %q", effUser)
		}
	}
	return effType, effUser, false, ""
}

func isPrivilegedWindowsAccount(userName string) bool {
	u := strings.ToLower(strings.TrimSpace(userName))
	if u == "" {
		return false
	}
	if strings.Contains(u, `nt authority\system`) || strings.Contains(u, `builtin\administrators`) {
		return true
	}
	acct := u
	if idx := strings.LastIndex(acct, `\`); idx >= 0 {
		acct = acct[idx+1:]
	}
	if idx := strings.Index(acct, "@"); idx >= 0 {
		acct = acct[:idx]
	}
	acct = strings.TrimSpace(acct)
	switch acct {
	case "administrator", "administrators", "admin", "system", "localsystem", "root":
		return true
	}
	if strings.HasPrefix(acct, "admin") ||
		strings.HasSuffix(acct, "admin") ||
		strings.HasSuffix(acct, "admins") ||
		strings.Contains(acct, "_admin") ||
		strings.Contains(acct, "-admin") ||
		strings.Contains(acct, ".admin") ||
		strings.Contains(acct, "domain_admin") ||
		strings.Contains(acct, "domain-admin") ||
		strings.Contains(acct, "enterprise_admin") ||
		strings.Contains(acct, "enterprise-admin") {
		return true
	}
	return false
}

func formatOptionalUser(userName string) string {
	if strings.TrimSpace(userName) == "" {
		return ""
	}
	return fmt.Sprintf(" (userName=%q)", userName)
}

func resolveIISWorkerAppPool(p model.ProcessInfo) string {
	if p.Cmdline != "" {
		if ap := extractIISAppPoolArg(splitWindowsArgs(p.Cmdline)); ap != "" {
			return ap
		}
	}
	ep := strings.TrimSpace(p.Entrypoint)
	if ep != "" && !strings.EqualFold(ep, "w3wp.exe") && !strings.EqualFold(ep, "w3wp") {
		if l := strings.LastIndex(ep, "("); l >= 0 && strings.HasSuffix(ep, ")") {
			inner := strings.TrimSpace(ep[l+1 : len(ep)-1])
			if inner != "" {
				return inner
			}
		}
		return ep
	}
	return ""
}

// splitWindowsArgs splits a command line into arguments respecting single/double quotes
// without interpreting Windows backslashes as escape characters.
func splitWindowsArgs(cmdline string) []string {
	var args []string
	var cur strings.Builder
	var quote byte
	inTok := false
	for i := 0; i < len(cmdline); i++ {
		ch := cmdline[i]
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
		case ' ', '\t', '\r', '\n':
			if inTok {
				args = append(args, cur.String())
				cur.Reset()
				inTok = false
			}
		default:
			cur.WriteByte(ch)
			inTok = true
		}
	}
	if inTok {
		args = append(args, cur.String())
	}
	return args
}

func (c *iisAppHostHardeningConfig) httpsBindingsForPool(poolName string) []iisHTTPSBindingInfo {
	if c == nil || len(c.HTTPSBindings) == 0 {
		return nil
	}
	key := strings.ToLower(strings.TrimSpace(poolName))
	if key == "" {
		return c.HTTPSBindings
	}
	var matched []iisHTTPSBindingInfo
	for _, b := range c.HTTPSBindings {
		for _, ap := range b.AppPools {
			if ap == key {
				matched = append(matched, b)
				break
			}
		}
	}
	if len(matched) > 0 {
		return matched
	}
	return c.HTTPSBindings
}

func parseIISSSLFlags(raw string) (uint64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, true
	}
	if v, err := strconv.ParseUint(s, 0, 64); err == nil {
		return v, true
	}
	var mask uint64
	valid := false
	for _, part := range strings.Split(s, ",") {
		tok := strings.ToLower(strings.TrimSpace(part))
		switch tok {
		case "", "none":
			valid = true
		case "sni":
			mask |= 0x01
			valid = true
		case "centralcertstore":
			mask |= 0x02
			valid = true
		case "disablehttp2":
			mask |= 0x04
			valid = true
		case "disableocspstp":
			mask |= 0x08
			valid = true
		case "disablequic":
			mask |= 0x10
			valid = true
		case "disablelegacytls":
			mask |= iisSSLFlagDisableLegacy
			valid = true
		case "disabletls13":
			mask |= 0x40
			valid = true
		case "disablesessionidreuse":
			mask |= 0x80
			valid = true
		case "negotiateclientcert":
			mask |= 0x100
			valid = true
		default:
			if v, err := strconv.ParseUint(tok, 0, 64); err == nil {
				mask |= v
				valid = true
			}
		}
	}
	return mask, valid
}

type schannelAuditSummary struct {
	Checked            bool
	ExplicitlyEnabled  []string
	NotDisabled        []string
	AllLegacyDisabled  bool
}

func evaluateSchannelProtocols(reader func(protocol string) (SchannelProtocolState, bool, error)) schannelAuditSummary {
	summary := schannelAuditSummary{}
	var queried int
	for _, proto := range []string{"TLS 1.0", "TLS 1.1"} {
		st, present, err := reader(proto)
		if err != nil {
			continue
		}
		queried++
		if !present {
			summary.NotDisabled = append(summary.NotDisabled, proto+" (SCHANNEL key unset)")
			continue
		}
		if st.Enabled != nil && *st.Enabled {
			summary.ExplicitlyEnabled = append(summary.ExplicitlyEnabled, proto+" (Enabled=1)")
			continue
		}
		if st.Enabled != nil && !*st.Enabled {
			// Explicitly disabled (Enabled=0).
			continue
		}
		if st.DisabledByDefault != nil && *st.DisabledByDefault {
			// Disabled by default and not explicitly enabled.
			continue
		}
		summary.NotDisabled = append(summary.NotDisabled, proto+" (DisabledByDefault=0 or unset)")
	}
	if queried > 0 {
		summary.Checked = true
		summary.AllLegacyDisabled = len(summary.ExplicitlyEnabled) == 0 && len(summary.NotDisabled) == 0
	}
	return summary
}

func evaluateIISWeakTLS(sc schannelAuditSummary, httpsBindings []iisHTTPSBindingInfo) (bool, string) {
	var missingLegacyFlag []string
	for _, b := range httpsBindings {
		if (b.SSLFlags & iisSSLFlagDisableLegacy) == 0 {
			desc := firstStr(b.BindingInformation, b.SiteName, "https")
			missingLegacyFlag = append(missingLegacyFlag, desc)
		}
	}
	allBindingsDisableLegacy := len(httpsBindings) > 0 && len(missingLegacyFlag) == 0

	if sc.Checked {
		if sc.AllLegacyDisabled {
			return false, ""
		}
		if len(sc.ExplicitlyEnabled) > 0 {
			msg := "Windows SCHANNEL has legacy protocols enabled: " + strings.Join(sc.ExplicitlyEnabled, ", ")
			if len(missingLegacyFlag) > 0 {
				msg += fmt.Sprintf("; IIS HTTPS binding(s) %s also omit DisableLegacyTLS (0x20)", strings.Join(missingLegacyFlag, ", "))
			}
			return true, msg
		}
		if len(sc.NotDisabled) > 0 {
			if allBindingsDisableLegacy {
				return false, ""
			}
			msg := "Windows SCHANNEL does not disable legacy protocols: " + strings.Join(sc.NotDisabled, ", ")
			if len(missingLegacyFlag) > 0 {
				msg += fmt.Sprintf("; IIS HTTPS binding(s) %s omit DisableLegacyTLS (0x20)", strings.Join(missingLegacyFlag, ", "))
			}
			return true, msg
		}
		return false, ""
	}

	// No SCHANNEL reader available (e.g. offline/cross-platform inspection of applicationHost.config).
	if len(missingLegacyFlag) > 0 {
		return true, fmt.Sprintf("IIS HTTPS binding(s) %s omit DisableLegacyTLS (sslFlags bit 0x20)", strings.Join(missingLegacyFlag, ", "))
	}
	return false, ""
}

func readWindowsSchannelProtocol(protocol string) (SchannelProtocolState, bool, error) {
	keyPath := fmt.Sprintf(`HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\%s\Server`, protocol)
	ctx, cancel := context.WithTimeout(context.Background(), schannelRegQueryTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "reg", "query", keyPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		outLower := strings.ToLower(string(out))
		if strings.Contains(outLower, "unable to find") || strings.Contains(outLower, "cannot find") {
			return SchannelProtocolState{}, false, nil
		}
		return SchannelProtocolState{}, false, err
	}
	return parseRegQuerySchannelOutput(string(out)), true, nil
}

func parseRegQuerySchannelOutput(output string) SchannelProtocolState {
	var st SchannelProtocolState
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		name := fields[0]
		regType := strings.ToUpper(fields[1])
		if regType != "REG_DWORD" && regType != "REG_QWORD" {
			continue
		}
		val, err := strconv.ParseUint(fields[2], 0, 64)
		if err != nil {
			continue
		}
		b := val != 0
		if strings.EqualFold(name, "Enabled") {
			st.Enabled = &b
		} else if strings.EqualFold(name, "DisabledByDefault") {
			st.DisabledByDefault = &b
		}
	}
	return st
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
		keyLower := strings.ToLower(key)

		if keyLower == "match" {
			// If already inside a conditional Include from a parent Match block, stay conditional.
			if parentConditional {
				inConditional = true
			} else {
				inConditional = !isSSHDMatchAll(val)
			}
			continue
		}

		if keyLower == "include" {
			if depth >= maxSSHDIncludeDepth {
				continue
			}
			for _, pattern := range splitSSHDTokens(val) {
				if st.filesRead >= maxSSHDConfigFiles {
					break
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
						break
					}
					st.parseFile(m, depth+1, inConditional)
				}
			}
			continue
		}

		if inConditional {
			continue
		}

		tokens := splitSSHDTokens(val)
		if len(tokens) == 0 {
			continue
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

	// 1. Locate base unit file (explicit override map -> unitDirs highest-to-lowest priority).
	var primaryPath string
	if opts.SystemdUnitPaths != nil {
		if p, ok := opts.SystemdUnitPaths[unitName]; ok && p != "" {
			primaryPath = p
		} else if templateName != "" {
			if p, ok := opts.SystemdUnitPaths[templateName]; ok && p != "" {
				primaryPath = p
			}
		}
	}
	if primaryPath == "" {
		for _, dir := range unitDirs {
			cand := filepath.Join(dir, unitName)
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				primaryPath = cand
				break
			}
		}
	}
	if primaryPath == "" && templateName != "" {
		for _, dir := range unitDirs {
			cand := filepath.Join(dir, templateName)
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				primaryPath = cand
				break
			}
		}
	}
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

	// 2. Collect and apply drop-in overrides (<template>.d/*.conf then <unit>.d/*.conf).
	var dropInDirs []string
	if opts.SystemdUnitPaths != nil {
		dropInDirs = append(dropInDirs, filepath.Dir(primaryPath))
		if len(opts.SystemdUnitDirs) > 0 {
			dropInDirs = append(dropInDirs, opts.SystemdUnitDirs...)
		}
	} else {
		dropInDirs = unitDirs
	}

	applied := 0
	if templateName != "" {
		for _, p := range collectSystemdDropIns(dropInDirs, templateName, maxSystemdDropInFiles-applied) {
			if applySystemdUnitFile(p, res) {
				applied++
			}
		}
	}
	for _, p := range collectSystemdDropIns(dropInDirs, unitName, maxSystemdDropInFiles-applied) {
		if applySystemdUnitFile(p, res) {
			applied++
		}
	}

	return res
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
