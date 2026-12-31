package agent

import (
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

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

	// HostEtc overrides /etc for passive read-only EO 14412 SSH public key,
	// strongSwan/Libreswan IPsec/IKE, and nginx/HAProxy DH parameter audits.
	// Falls back to KARON_HOST_ETC env var (or /etc on Linux when unset).
	HostEtc string
}

// deepHardeningSweep holds lazily loaded per-sweep caches so 500+ process sweeps stay
// well within CPU/RAM budgets.
type deepHardeningSweep struct {
	opts          DeepHardeningOptions
	findings      []model.SecurityFinding
	seen          map[string]bool
	appHostLoaded bool
	appHostCfg    *iisAppHostHardeningConfig
	schannelReady bool
	schannelRes   schannelAuditSummary
	webCfgCache   map[string]webConfigCustomErrorsResult
	sshdCache     map[string]sshdEffectiveConfig
	systemdCache  map[string]*systemdServiceHardening
	eo14412Seen   map[string]bool
}

func (s *deepHardeningSweep) addFinding(f model.SecurityFinding) {
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	key := fmt.Sprintf("%s|%d|%s|%s", f.CheckID, f.PID, f.AppName, f.Title)
	if s.seen[key] {
		return
	}
	s.seen[key] = true
	s.findings = append(s.findings, f)
}

func (s *deepHardeningSweep) addEO14412Finding(f model.SecurityFinding, configPath string) {
	if s.eo14412Seen == nil {
		s.eo14412Seen = map[string]bool{}
	}
	key := fmt.Sprintf("%s|%d|%s|%s", f.CheckID, f.PID, f.ProcessName, configPath)
	if s.eo14412Seen[key] {
		return
	}
	s.eo14412Seen[key] = true
	s.findings = append(s.findings, f)
}

// AuditDeepHardening performs strictly read-only deep configuration hardening checks for
// Windows IIS (web.config customErrors, applicationHost.config AppPool identity, SCHANNEL +
// HTTPS binding sslFlags), Linux services (sshd_config, systemd unit sandboxing), and
// EO 14412 passive SSH/IKE/TLS cryptographic posture audits.
func AuditDeepHardening(host model.HostInfo, procs []model.ProcessInfo, opts DeepHardeningOptions) []model.SecurityFinding {
	sweep := deepHardeningSweep{
		opts: opts,
	}
	checkSystemd := opts.ProcRoot != "" || runtime.GOOS == "linux"
	sawSSHD := false

	for _, p := range procs {
		if isIISProcess(p) {
			sweep.auditIISProcess(p)
		}
		if isSSHDProcess(p) {
			sawSSHD = true
			sweep.auditSSHDProcess(p)
		}
		if checkSystemd && p.PID > 0 {
			sweep.auditSystemdProcess(p)
		}
	}

	sweep.auditEO14412HostAndProcesses(procs, sawSSHD)
	return sweep.findings
}

// --- Bounded Read & Shared Argument Helpers ---

var errFileTooLarge = errors.New("file exceeds safety size cap")

func readDeepHardeningFile(path string, maxBytes int64) ([]byte, error) {
	f, err := openSafeReadOnly(path)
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
