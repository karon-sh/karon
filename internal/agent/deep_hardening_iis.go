package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

const (
	maxIISConfigReadBytes   int64 = 1 << 20 // 1 MiB cap for web.config / applicationHost.config
	schannelRegQueryTimeout       = 2 * time.Second
	iisSSLFlagDisableLegacy       = uint64(0x20)
)

// --- Per-Sweep IIS Orchestration ---

func (s *deepHardeningSweep) loadIISAppHost() *iisAppHostHardeningConfig {
	if s.appHostLoaded {
		return s.appHostCfg
	}
	s.appHostLoaded = true
	cfgPath := s.opts.IISConfigPath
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
	s.appHostCfg = parseIISAppHostHardeningConfig(cfgPath)
	return s.appHostCfg
}

func (s *deepHardeningSweep) loadSchannel() schannelAuditSummary {
	if s.schannelReady {
		return s.schannelRes
	}
	s.schannelReady = true
	reader := s.opts.ReadSchannelProtocol
	if reader == nil && runtime.GOOS == "windows" {
		reader = readWindowsSchannelProtocol
	}
	if reader == nil {
		return s.schannelRes
	}
	s.schannelRes = evaluateSchannelProtocols(reader)
	return s.schannelRes
}

func (s *deepHardeningSweep) auditIISProcess(p model.ProcessInfo) {
	s.auditIISCustomErrors(p)

	cfg := s.loadIISAppHost()
	poolName := resolveIISWorkerAppPool(p)

	s.auditIISElevatedAppPool(p, cfg, poolName)
	s.auditIISWeakTLS(p, cfg, poolName)
}

func (s *deepHardeningSweep) auditIISCustomErrors(p model.ProcessInfo) {
	if p.ServedDir == "" {
		return
	}
	if s.webCfgCache == nil {
		s.webCfgCache = map[string]webConfigCustomErrorsResult{}
	}
	res, ok := s.webCfgCache[p.ServedDir]
	if !ok {
		res = inspectIISWebConfigCustomErrors(p.ServedDir)
		s.webCfgCache[p.ServedDir] = res
	}
	if !res.CustomErrorsOff {
		return
	}
	s.addFinding(model.SecurityFinding{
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

func (s *deepHardeningSweep) auditIISElevatedAppPool(p model.ProcessInfo, cfg *iisAppHostHardeningConfig, poolName string) {
	if cfg == nil || poolName == "" {
		return
	}
	idType, userName, elevated, reason := cfg.resolveAppPoolIdentity(poolName)
	if !elevated {
		return
	}
	s.addFinding(model.SecurityFinding{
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

func (s *deepHardeningSweep) auditIISWeakTLS(p model.ProcessInfo, cfg *iisAppHostHardeningConfig, poolName string) {
	sc := s.loadSchannel()
	var httpsBindings []iisHTTPSBindingInfo
	if cfg != nil {
		httpsBindings = cfg.httpsBindingsForPool(poolName)
	}
	weak, reason := evaluateIISWeakTLS(sc, httpsBindings)
	if !weak {
		return
	}
	s.addFinding(model.SecurityFinding{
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
	Checked           bool
	ExplicitlyEnabled []string
	NotDisabled       []string
	AllLegacyDisabled bool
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
