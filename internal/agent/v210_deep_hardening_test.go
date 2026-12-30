package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/karon-sh/karon/internal/model"
)

func boolPtr(b bool) *bool { return &b }

func offlineSchannelStub(string) (SchannelProtocolState, bool, error) {
	return SchannelProtocolState{}, false, os.ErrNotExist
}

func findFindingsByCheck(findings []model.SecurityFinding, checkID string) []model.SecurityFinding {
	var out []model.SecurityFinding
	for _, f := range findings {
		if f.CheckID == checkID {
			out = append(out, f)
		}
	}
	return out
}

func assertNoSecretCanary(t *testing.T, findings []model.SecurityFinding, canaries ...string) {
	t.Helper()
	raw, err := json.Marshal(findings)
	if err != nil {
		t.Fatalf("marshal findings: %v", err)
	}
	blob := string(raw)
	for _, c := range canaries {
		if strings.Contains(blob, c) {
			t.Fatalf("secret canary %q leaked into SecurityFinding payload: %s", c, blob)
		}
	}
}

func TestV210DeepHardening_IISCustomErrorsOff(t *testing.T) {
	host := model.HostInfo{Hostname: "iis-web-01", OS: "windows"}

	t.Run("positive_with_secret_canary_and_posture_wiring", func(t *testing.T) {
		dir := t.TempDir()
		canaryConn := "CANARY_SQL_CONN_PASSWORD_9911"
		canaryAppKey := "CANARY_APPSETTINGS_TOKEN_8822"
		webCfg := `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <connectionStrings>
    <add name="ProdDB" connectionString="Server=sql01;User Id=sa;Password=` + canaryConn + `;TrustServerCertificate=True&amp;Encrypt=True" />
  </connectionStrings>
  <appSettings>
    <add key="StripeSecret" value="` + canaryAppKey + `" />
  </appSettings>
  <system.web>
    <!-- <customErrors mode="On" /> -->
    <customErrors mode="Off" />
  </system.web>
</configuration>`
		if err := os.WriteFile(filepath.Join(dir, "web.config"), []byte(webCfg), 0o600); err != nil {
			t.Fatal(err)
		}

		proc := model.ProcessInfo{
			PID:        4100,
			Name:       "w3wp.exe",
			Exe:        `C:\Windows\System32\inetsrv\w3wp.exe`,
			Framework:  "IIS / ASP.NET Framework",
			Runtime:    "dotnet-framework",
			AppName:    "orders-portal",
			Entrypoint: "OrdersSite (OrdersPool)",
			ServedDir:  dir,
		}

		// Verify wiring through AuditHostPosture (which invokes AuditProcessPosture -> AuditDeepHardening)
		// and deduplication when identical processes are audited.
		findings := AuditHostPosture(host, []model.ProcessInfo{proc, proc}, nil)
		hits := findFindingsByCheck(findings, "iis-custom-errors-off")
		if len(hits) != 1 {
			t.Fatalf("expected 1 deduplicated iis-custom-errors-off finding, got %d: %+v", len(hits), hits)
		}
		if hits[0].Severity != "MEDIUM" {
			t.Fatalf("expected MEDIUM severity, got %q", hits[0].Severity)
		}
		assertNoSecretCanary(t, findings, canaryConn, canaryAppKey)
	})

	t.Run("case_insensitive_and_non_strict_xml_Web_config", func(t *testing.T) {
		dir := t.TempDir()
		webCfg := `<CONFIGURATION>
  <appSettings>
    <add key="BrokenAmp" value="a&b=CANARY_BROKEN_AMP" />
  </appSettings>
  <SYSTEM.WEB>
    <CUSTOMERRORS MODE="off" />
  </SYSTEM.WEB>
</CONFIGURATION>`
		if err := os.WriteFile(filepath.Join(dir, "Web.config"), []byte(webCfg), 0o600); err != nil {
			t.Fatal(err)
		}
		procs := []model.ProcessInfo{{
			PID: 4101, Name: "w3wp.exe", ServedDir: dir, Runtime: "dotnet-framework",
		}}
		findings := AuditDeepHardening(host, procs, DeepHardeningOptions{
			IISConfigPath:        filepath.Join(dir, "nonexistent-applicationHost.config"),
			ReadSchannelProtocol: offlineSchannelStub,
		})
		hits := findFindingsByCheck(findings, "iis-custom-errors-off")
		if len(hits) != 1 || hits[0].Severity != "MEDIUM" {
			t.Fatalf("expected 1 MEDIUM finding for uppercase Web.config, got %+v", hits)
		}
		assertNoSecretCanary(t, findings, "CANARY_BROKEN_AMP")
	})

	t.Run("negative_remoteonly_on_and_commented_out", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body string
		}{
			{"remote_only", `<configuration><system.web><customErrors mode="RemoteOnly" /></system.web></configuration>`},
			{"mode_on", `<configuration><system.web><customErrors mode="On" /></system.web></configuration>`},
			{"commented_off", `<configuration><system.web><!-- <customErrors mode="Off" /> --><customErrors mode="RemoteOnly" /></system.web></configuration>`},
			{"only_commented_off", `<configuration><system.web><!-- <customErrors mode="Off" /> --></system.web></configuration>`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, "web.config"), []byte(tc.body), 0o600); err != nil {
					t.Fatal(err)
				}
				findings := AuditDeepHardening(host, []model.ProcessInfo{{
					PID: 4102, Name: "w3wp.exe", ServedDir: dir,
				}}, DeepHardeningOptions{
					IISConfigPath:        filepath.Join(dir, "nonexistent-applicationHost.config"),
					ReadSchannelProtocol: offlineSchannelStub,
				})
				if hits := findFindingsByCheck(findings, "iis-custom-errors-off"); len(hits) != 0 {
					t.Fatalf("[%s] unexpected iis-custom-errors-off finding: %+v", tc.name, hits)
				}
			})
		}
	})

	t.Run("size_cap_1MiB_rejects_oversized_web_config", func(t *testing.T) {
		dir := t.TempDir()
		padding := strings.Repeat(" ", int(maxIISConfigReadBytes)+256)
		oversized := `<configuration><system.web>` + padding + `<customErrors mode="Off" /></system.web></configuration>`
		if err := os.WriteFile(filepath.Join(dir, "web.config"), []byte(oversized), 0o600); err != nil {
			t.Fatal(err)
		}
		findings := AuditDeepHardening(host, []model.ProcessInfo{{
			PID: 4103, Name: "w3wp.exe", ServedDir: dir,
		}}, DeepHardeningOptions{
			IISConfigPath:        filepath.Join(dir, "nonexistent-applicationHost.config"),
			ReadSchannelProtocol: offlineSchannelStub,
		})
		if hits := findFindingsByCheck(findings, "iis-custom-errors-off"); len(hits) != 0 {
			t.Fatalf("oversized (>1 MiB) web.config must be skipped, got %+v", hits)
		}
	})
}

func TestV210DeepHardening_IISElevatedAppPool(t *testing.T) {
	host := model.HostInfo{Hostname: "iis-app-01", OS: "windows"}
	canaryPass := "CANARY_IIS_POOL_PASSWORD_7744"

	appHostXML := `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <applicationPools>
      <!-- <add name="CommentedPool"><processModel identityType="LocalSystem" /></add> -->
      <add name="SystemPool" managedRuntimeVersion="v4.0">
        <processModel identityType="LocalSystem" />
      </add>
      <add name="NumericSystemPool" managedRuntimeVersion="v4.0">
        <processModel identityType="0" />
      </add>
      <add name="AdminSpecificPool" managedRuntimeVersion="v4.0">
        <processModel identityType="SpecificUser" userName="CORP\Administrator" password="` + canaryPass + `" />
      </add>
      <add name="DomainAdminSvcPool" managedRuntimeVersion="v4.0">
        <processModel identityType="SpecificUser" userName="CORP\svc-domain-admin" password="` + canaryPass + `" />
      </add>
      <add name="LeastPrivSpecificPool" managedRuntimeVersion="v4.0">
        <processModel identityType="SpecificUser" userName="CORP\svc_billing_web" password="` + canaryPass + `" />
      </add>
      <add name="SafeOverridePool" managedRuntimeVersion="">
        <processModel identityType="ApplicationPoolIdentity" />
      </add>
      <add name="InheritedDefaultPool" managedRuntimeVersion="v4.0" />
      <applicationPoolDefaults>
        <processModel identityType="LocalSystem" />
      </applicationPoolDefaults>
    </applicationPools>
  </system.applicationHost>
</configuration>`

	cfgPath := filepath.Join(t.TempDir(), "applicationHost.config")
	if err := os.WriteFile(cfgPath, []byte(appHostXML), 0o600); err != nil {
		t.Fatal(err)
	}

	procs := []model.ProcessInfo{
		{PID: 5001, Name: "w3wp.exe", Cmdline: `C:\Windows\System32\inetsrv\w3wp.exe -ap "SystemPool" -v "v4.0"`},
		{PID: 5002, Name: "w3wp.exe", Entrypoint: "LegacySite (NumericSystemPool)"},
		{PID: 5003, Name: "w3wp.exe", Cmdline: `w3wp.exe -ap "AdminSpecificPool"`},
		{PID: 5004, Name: "w3wp.exe", Entrypoint: "DomainAdminSvcPool"},
		{PID: 5005, Name: "w3wp.exe", Cmdline: `w3wp.exe -ap "LeastPrivSpecificPool"`},
		{PID: 5006, Name: "w3wp.exe", Cmdline: `w3wp.exe -ap "SafeOverridePool"`},
		{PID: 5007, Name: "w3wp.exe", Cmdline: `w3wp.exe -ap "InheritedDefaultPool"`},
	}

	findings := AuditDeepHardening(host, procs, DeepHardeningOptions{
		IISConfigPath:        cfgPath,
		ReadSchannelProtocol: offlineSchannelStub,
	})
	hits := findFindingsByCheck(findings, "iis-elevated-apppool")

	gotByPID := map[int32]model.SecurityFinding{}
	for _, f := range hits {
		gotByPID[f.PID] = f
		if f.Severity != "HIGH" {
			t.Fatalf("PID %d: expected HIGH severity, got %q", f.PID, f.Severity)
		}
		if !strings.Contains(f.Remediation, "ApplicationPoolIdentity") {
			t.Fatalf("PID %d: remediation must recommend ApplicationPoolIdentity, got %q", f.PID, f.Remediation)
		}
	}

	for _, wantPID := range []int32{5001, 5002, 5003, 5004, 5007} {
		if _, ok := gotByPID[wantPID]; !ok {
			t.Errorf("expected iis-elevated-apppool for PID %d; got %+v", wantPID, hits)
		}
	}
	for _, safePID := range []int32{5005, 5006} {
		if f, ok := gotByPID[safePID]; ok {
			t.Errorf("did NOT expect iis-elevated-apppool for safe PID %d; got %+v", safePID, f)
		}
	}
	assertNoSecretCanary(t, findings, canaryPass)

	// Size cap (> 1 MiB) test
	oversizedPath := filepath.Join(t.TempDir(), "applicationHost.config")
	bigXML := `<configuration><system.applicationHost><applicationPools>` +
		strings.Repeat(" ", int(maxIISConfigReadBytes)+256) +
		`<add name="SystemPool"><processModel identityType="LocalSystem" /></add></applicationPools></system.applicationHost></configuration>`
	if err := os.WriteFile(oversizedPath, []byte(bigXML), 0o600); err != nil {
		t.Fatal(err)
	}
	bigFindings := AuditDeepHardening(host, procs[:1], DeepHardeningOptions{
		IISConfigPath:        oversizedPath,
		ReadSchannelProtocol: offlineSchannelStub,
	})
	if len(findFindingsByCheck(bigFindings, "iis-elevated-apppool")) != 0 {
		t.Fatalf("oversized (>1 MiB) applicationHost.config must be skipped")
	}
}

func TestV210DeepHardening_IISWeakTLSSchannel(t *testing.T) {
	host := model.HostInfo{Hostname: "iis-tls-01", OS: "windows"}
	worker := model.ProcessInfo{
		PID:        6001,
		Name:       "w3wp.exe",
		Cmdline:    `w3wp.exe -ap "CheckoutPool"`,
		Entrypoint: "CheckoutSite (CheckoutPool)",
	}

	writeAppHost := func(t *testing.T, sslFlags string) string {
		t.Helper()
		xmlBody := `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <applicationPools>
      <add name="CheckoutPool"><processModel identityType="ApplicationPoolIdentity" /></add>
    </applicationPools>
    <sites>
      <site name="CheckoutSite" id="1">
        <application path="/" applicationPool="CheckoutPool" />
        <bindings>
          <binding protocol="https" bindingInformation="*:443:checkout.corp.internal" sslFlags="` + sslFlags + `" />
        </bindings>
      </site>
    </sites>
  </system.applicationHost>
</configuration>`
		p := filepath.Join(t.TempDir(), "applicationHost.config")
		if err := os.WriteFile(p, []byte(xmlBody), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("schannel_tls10_explicitly_enabled_flags_HIGH", func(t *testing.T) {
		cfgPath := writeAppHost(t, "32") // DisableLegacyTLS set, but SCHANNEL explicitly enables TLS 1.0
		findings := AuditDeepHardening(host, []model.ProcessInfo{worker}, DeepHardeningOptions{
			IISConfigPath: cfgPath,
			ReadSchannelProtocol: func(proto string) (SchannelProtocolState, bool, error) {
				if proto == "TLS 1.0" {
					return SchannelProtocolState{Enabled: boolPtr(true), DisabledByDefault: boolPtr(false)}, true, nil
				}
				return SchannelProtocolState{Enabled: boolPtr(false), DisabledByDefault: boolPtr(true)}, true, nil
			},
		})
		hits := findFindingsByCheck(findings, "iis-weak-tls-schannel")
		if len(hits) != 1 || hits[0].Severity != "HIGH" {
			t.Fatalf("expected 1 HIGH iis-weak-tls-schannel finding, got %+v", hits)
		}
	})

	t.Run("schannel_both_disabled_is_clean", func(t *testing.T) {
		cfgPath := writeAppHost(t, "0")
		findings := AuditDeepHardening(host, []model.ProcessInfo{worker}, DeepHardeningOptions{
			IISConfigPath: cfgPath,
			ReadSchannelProtocol: func(_ string) (SchannelProtocolState, bool, error) {
				return SchannelProtocolState{Enabled: boolPtr(false), DisabledByDefault: boolPtr(true)}, true, nil
			},
		})
		if hits := findFindingsByCheck(findings, "iis-weak-tls-schannel"); len(hits) != 0 {
			t.Fatalf("expected no finding when SCHANNEL disables TLS 1.0 & 1.1, got %+v", hits)
		}
	})

	t.Run("schannel_unset_without_DisableLegacyTLS_flags_HIGH", func(t *testing.T) {
		cfgPath := writeAppHost(t, "1") // Sni only, missing 0x20
		findings := AuditDeepHardening(host, []model.ProcessInfo{worker}, DeepHardeningOptions{
			IISConfigPath: cfgPath,
			ReadSchannelProtocol: func(_ string) (SchannelProtocolState, bool, error) {
				return SchannelProtocolState{}, false, nil
			},
		})
		hits := findFindingsByCheck(findings, "iis-weak-tls-schannel")
		if len(hits) != 1 || hits[0].Severity != "HIGH" {
			t.Fatalf("expected 1 HIGH finding when SCHANNEL unset and sslFlags lacks 0x20, got %+v", hits)
		}
	})

	t.Run("schannel_unset_mitigated_by_DisableLegacyTLS_bit_0x20_and_symbolic", func(t *testing.T) {
		for _, flagVal := range []string{"32", "33", "0x20", "Sni, DisableLegacyTLS"} {
			cfgPath := writeAppHost(t, flagVal)
			findings := AuditDeepHardening(host, []model.ProcessInfo{worker}, DeepHardeningOptions{
				IISConfigPath: cfgPath,
				ReadSchannelProtocol: func(_ string) (SchannelProtocolState, bool, error) {
					return SchannelProtocolState{}, false, nil
				},
			})
			if hits := findFindingsByCheck(findings, "iis-weak-tls-schannel"); len(hits) != 0 {
				t.Fatalf("sslFlags=%q should satisfy DisableLegacyTLS, got %+v", flagVal, hits)
			}
		}
	})

	t.Run("offline_https_binding_without_DisableLegacyTLS_flags_HIGH", func(t *testing.T) {
		cfgPath := writeAppHost(t, "0")
		findings := AuditDeepHardening(host, []model.ProcessInfo{worker}, DeepHardeningOptions{
			IISConfigPath:        cfgPath,
			ReadSchannelProtocol: offlineSchannelStub,
		})
		hits := findFindingsByCheck(findings, "iis-weak-tls-schannel")
		if len(hits) != 1 || hits[0].Severity != "HIGH" {
			t.Fatalf("expected 1 HIGH finding for HTTPS binding missing 0x20, got %+v", hits)
		}
	})

	t.Run("parse_reg_query_output", func(t *testing.T) {
		regOut := `
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server
    Enabled    REG_DWORD    0x0
    DisabledByDefault    REG_DWORD    0x1
`
		st := parseRegQuerySchannelOutput(regOut)
		if st.Enabled == nil || *st.Enabled {
			t.Fatalf("expected Enabled=false, got %+v", st.Enabled)
		}
		if st.DisabledByDefault == nil || !*st.DisabledByDefault {
			t.Fatalf("expected DisabledByDefault=true, got %+v", st.DisabledByDefault)
		}

		regEnabled := `
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server
    Enabled    REG_DWORD    0xffffffff
    DisabledByDefault    REG_DWORD    0x0
`
		st2 := parseRegQuerySchannelOutput(regEnabled)
		if st2.Enabled == nil || !*st2.Enabled {
			t.Fatalf("expected Enabled=true for 0xffffffff, got %+v", st2.Enabled)
		}
		if st2.DisabledByDefault == nil || *st2.DisabledByDefault {
			t.Fatalf("expected DisabledByDefault=false, got %+v", st2.DisabledByDefault)
		}
	})
}

func TestV210DeepHardening_LinuxSSHDWeakConfig(t *testing.T) {
	host := model.HostInfo{Hostname: "prod-bastion-01", OS: "linux"}
	sshdPublic := model.ProcessInfo{
		PID:               7001,
		Name:              "sshd",
		Exe:               "/usr/sbin/sshd",
		Cmdline:           "/usr/sbin/sshd -D",
		ListeningPorts:    []uint32{22},
		ListeningBindings: []string{"0.0.0.0:22"},
		Exposure:          "network",
	}

	t.Run("positive_root_HIGH_and_password_MEDIUM_with_equals_syntax", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "sshd_config")
		body := strings.Join([]string{
			"# OpenSSH server config",
			"PermitRootLogin=yes # trailing comment",
			"PasswordAuthentication = yes",
		}, "\n")
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}

		findings := AuditDeepHardening(host, []model.ProcessInfo{sshdPublic}, DeepHardeningOptions{SSHDConfigPath: cfgPath})
		hits := findFindingsByCheck(findings, "linux-sshd-weak-config")
		if len(hits) != 2 {
			t.Fatalf("expected 2 linux-sshd-weak-config findings (HIGH + MEDIUM), got %d: %+v", len(hits), hits)
		}
		var sawHigh, sawMed bool
		for _, f := range hits {
			if f.Severity == "HIGH" && strings.Contains(f.Title, "PermitRootLogin") {
				sawHigh = true
			}
			if f.Severity == "MEDIUM" && strings.Contains(f.Title, "PasswordAuthentication") {
				sawMed = true
			}
		}
		if !sawHigh || !sawMed {
			t.Fatalf("expected both HIGH PermitRootLogin and MEDIUM PasswordAuthentication, got %+v", hits)
		}
	})

	t.Run("loopback_listener_suppresses_password_auth_but_keeps_root_HIGH", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "sshd_config")
		if err := os.WriteFile(cfgPath, []byte("PermitRootLogin yes\nPasswordAuthentication yes\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		sshdLoopback := sshdPublic
		sshdLoopback.ListeningBindings = []string{"127.0.0.1:22", "[::1]:22"}
		sshdLoopback.Exposure = "loopback"

		findings := AuditDeepHardening(host, []model.ProcessInfo{sshdLoopback}, DeepHardeningOptions{SSHDConfigPath: cfgPath})
		hits := findFindingsByCheck(findings, "linux-sshd-weak-config")
		if len(hits) != 1 || hits[0].Severity != "HIGH" {
			t.Fatalf("expected only HIGH PermitRootLogin on loopback sshd, got %+v", hits)
		}
	})

	t.Run("first_match_wins_and_comments_ignored", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "sshd_config")
		body := strings.Join([]string{
			"   # PermitRootLogin yes",
			"# PasswordAuthentication=yes",
			"PermitRootLogin no",
			"PermitRootLogin yes",
			"PasswordAuthentication no",
			"PasswordAuthentication yes",
		}, "\n")
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		findings := AuditDeepHardening(host, []model.ProcessInfo{sshdPublic}, DeepHardeningOptions{SSHDConfigPath: cfgPath})
		if hits := findFindingsByCheck(findings, "linux-sshd-weak-config"); len(hits) != 0 {
			t.Fatalf("first-match-wins should keep 'no', got %+v", hits)
		}
	})

	t.Run("include_position_ordering_before_and_after", func(t *testing.T) {
		// Case A: Include BEFORE global 'no' -> included '01-weak.conf' wins!
		dirA := t.TempDir()
		dropA := filepath.Join(dirA, "sshd_config.d")
		if err := os.MkdirAll(dropA, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dropA, "01-weak.conf"), []byte("PermitRootLogin yes\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dropA, "99-hardened.conf"), []byte("PermitRootLogin no\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgA := filepath.Join(dirA, "sshd_config")
		if err := os.WriteFile(cfgA, []byte("Include sshd_config.d/*.conf\nPermitRootLogin no\nPasswordAuthentication no\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		hitsA := findFindingsByCheck(AuditDeepHardening(host, []model.ProcessInfo{sshdPublic}, DeepHardeningOptions{SSHDConfigPath: cfgA}), "linux-sshd-weak-config")
		if len(hitsA) != 1 || hitsA[0].Severity != "HIGH" {
			t.Fatalf("Include before 'no' should let 01-weak.conf win, got %+v", hitsA)
		}

		// Case B: Global 'no' BEFORE Include -> global 'no' wins over included 'yes'!
		cfgB := filepath.Join(dirA, "sshd_config_after")
		if err := os.WriteFile(cfgB, []byte("PermitRootLogin no\nPasswordAuthentication no\nInclude sshd_config.d/*.conf\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		hitsB := findFindingsByCheck(AuditDeepHardening(host, []model.ProcessInfo{sshdPublic}, DeepHardeningOptions{SSHDConfigPath: cfgB}), "linux-sshd-weak-config")
		if len(hitsB) != 0 {
			t.Fatalf("global 'no' before Include must win, got %+v", hitsB)
		}
	})

	t.Run("conditional_match_blocks_and_match_all", func(t *testing.T) {
		dir := t.TempDir()
		dropDir := filepath.Join(dir, "sshd_config.d")
		if err := os.MkdirAll(dropDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dropDir, "cond.conf"), []byte("PermitRootLogin yes\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dropDir, "tail_match.conf"), []byte("Match User deploy\n  PermitRootLogin yes\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		// Conditional Match + conditional Include must NOT fire global findings;
		// Match inside an included file must NOT bleed into parent after Include returns;
		// Match all DOES apply globally.
		cfgPath := filepath.Join(dir, "sshd_config")
		body := strings.Join([]string{
			"Include sshd_config.d/tail_match.conf",
			"PasswordAuthentication no", // must still be parsed as global (tail_match.conf did not bleed)
			"Match User emergency",
			"  PermitRootLogin yes",
			"  Include sshd_config.d/cond.conf",
			"Match Address 10.0.0.0/8",
			"  PasswordAuthentication yes",
			"Match all",
			"  PasswordAuthentication yes", // already set to 'no' earlier -> first-match-wins keeps 'no'
		}, "\n")
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		hits := findFindingsByCheck(AuditDeepHardening(host, []model.ProcessInfo{sshdPublic}, DeepHardeningOptions{SSHDConfigPath: cfgPath}), "linux-sshd-weak-config")
		if len(hits) != 0 {
			t.Fatalf("conditional Match blocks must not trigger global findings, got %+v", hits)
		}

		// Verify Match all DOES apply when directive was not previously set
		cfgAll := filepath.Join(dir, "sshd_config_match_all")
		bodyAll := "Match User deploy\n  PermitRootLogin yes\nMatch all\n  PasswordAuthentication yes\n"
		if err := os.WriteFile(cfgAll, []byte(bodyAll), 0o600); err != nil {
			t.Fatal(err)
		}
		hitsAll := findFindingsByCheck(AuditDeepHardening(host, []model.ProcessInfo{sshdPublic}, DeepHardeningOptions{SSHDConfigPath: cfgAll}), "linux-sshd-weak-config")
		if len(hitsAll) != 1 || hitsAll[0].Severity != "MEDIUM" {
			t.Fatalf("expected Match all PasswordAuthentication yes to fire MEDIUM only, got %+v", hitsAll)
		}
	})

	t.Run("include_depth_2_cap_cycle_guard_64_file_cap_and_256KiB_cap", func(t *testing.T) {
		// Depth 0 -> Depth 1 -> Depth 2 (applied) -> Depth 3 (ignored) + cycle back to depth 0
		dir := t.TempDir()
		d0 := filepath.Join(dir, "sshd_config")
		d1 := filepath.Join(dir, "d1.conf")
		d2 := filepath.Join(dir, "d2.conf")
		d3 := filepath.Join(dir, "d3.conf")
		_ = os.WriteFile(d0, []byte("Include d1.conf\n"), 0o600)
		_ = os.WriteFile(d1, []byte("Include d2.conf\nInclude sshd_config\n"), 0o600)
		_ = os.WriteFile(d2, []byte("Include d3.conf\nPasswordAuthentication yes\n"), 0o600)
		_ = os.WriteFile(d3, []byte("PermitRootLogin yes\n"), 0o600)

		hits := findFindingsByCheck(AuditDeepHardening(host, []model.ProcessInfo{sshdPublic}, DeepHardeningOptions{SSHDConfigPath: d0}), "linux-sshd-weak-config")
		if len(hits) != 1 || hits[0].Severity != "MEDIUM" {
			t.Fatalf("depth 2 PasswordAuthentication should apply while depth 3 PermitRootLogin is ignored, got %+v", hits)
		}

		// Max 64 files cap (1 main + 63 drop-ins = 64; 64th drop-in / 65th file is ignored)
		dir64 := t.TempDir()
		drop64 := filepath.Join(dir64, "sshd_config.d")
		_ = os.MkdirAll(drop64, 0o755)
		for i := 1; i <= 65; i++ {
			content := "# empty drop-in\n"
			if i == 65 {
				content = "PermitRootLogin yes\n"
			}
			_ = os.WriteFile(filepath.Join(drop64, fmt.Sprintf("%03d.conf", i)), []byte(content), 0o600)
		}
		cfg64 := filepath.Join(dir64, "sshd_config")
		_ = os.WriteFile(cfg64, []byte("PasswordAuthentication no\nInclude sshd_config.d/*.conf\n"), 0o600)
		if hits64 := findFindingsByCheck(AuditDeepHardening(host, []model.ProcessInfo{sshdPublic}, DeepHardeningOptions{SSHDConfigPath: cfg64}), "linux-sshd-weak-config"); len(hits64) != 0 {
			t.Fatalf("65th file must be skipped by 64-file cap, got %+v", hits64)
		}

		// 256 KiB size cap
		bigCfg := filepath.Join(t.TempDir(), "sshd_config")
		bigData := strings.Repeat("# padding\n", int(maxSSHDConfigReadBytes/10)+50) + "PermitRootLogin yes\n"
		_ = os.WriteFile(bigCfg, []byte(bigData), 0o600)
		if hitsBig := findFindingsByCheck(AuditDeepHardening(host, []model.ProcessInfo{sshdPublic}, DeepHardeningOptions{SSHDConfigPath: bigCfg}), "linux-sshd-weak-config"); len(hitsBig) != 0 {
			t.Fatalf("oversized (>256 KiB) sshd_config must be skipped, got %+v", hitsBig)
		}
	})

	t.Run("posture_wiring_via_sshd_dash_f_flag", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "custom_sshd_config")
		_ = os.WriteFile(cfgPath, []byte("PermitRootLogin yes\nPasswordAuthentication no\n"), 0o600)
		p := sshdPublic
		p.Cmdline = "/usr/sbin/sshd -D -f " + cfgPath
		findings := AuditProcessPosture(host, []model.ProcessInfo{p})
		hits := findFindingsByCheck(findings, "linux-sshd-weak-config")
		if len(hits) != 1 || hits[0].Severity != "HIGH" {
			t.Fatalf("AuditProcessPosture should detect sshd -f config, got %+v", hits)
		}
	})
}

func TestV210DeepHardening_LinuxSystemdHardening(t *testing.T) {
	host := model.HostInfo{Hostname: "prod-api-01", OS: "linux"}

	setupFakeProc := func(t *testing.T, pid int32, comm, cgroup string) string {
		t.Helper()
		procRoot := t.TempDir()
		pidDir := filepath.Join(procRoot, fmt.Sprintf("%d", pid))
		if err := os.MkdirAll(pidDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if comm != "" {
			if err := os.WriteFile(filepath.Join(pidDir, "comm"), []byte(comm+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(pidDir, "cgroup"), []byte(cgroup), 0o600); err != nil {
			t.Fatal(err)
		}
		return procRoot
	}

	t.Run("medium_missing_sandboxing_and_secret_canary_protection", func(t *testing.T) {
		canaryEnv := "CANARY_SYSTEMD_DB_SECRET_4455"
		canaryExec := "CANARY_SYSTEMD_EXEC_TOKEN_6677"
		procRoot := setupFakeProc(t, 8101, "payments-api", "0::/system.slice/payments.service\n")
		unitDir := t.TempDir()
		unitBody := strings.Join([]string{
			"[Unit]",
			"Description=Payments API",
			"[Service]",
			`Environment="DB_PASSWORD=` + canaryEnv + `" \`,
			`  User=root`, // line continuation of Environment= MUST NOT be parsed as User=root!
			`ExecStart=/opt/payments/payments-api --token=` + canaryExec,
			"User=payments",
			"PrivateTmp=yes",
		}, "\n")
		if err := os.WriteFile(filepath.Join(unitDir, "payments.service"), []byte(unitBody), 0o600); err != nil {
			t.Fatal(err)
		}

		proc := model.ProcessInfo{
			PID:               8101,
			Name:              "payments-api",
			ListeningPorts:    []uint32{8080},
			ListeningBindings: []string{"0.0.0.0:8080"},
			Exposure:          "network",
		}
		findings := AuditDeepHardening(host, []model.ProcessInfo{proc}, DeepHardeningOptions{
			ProcRoot:        procRoot,
			SystemdUnitDirs: []string{unitDir},
		})
		hits := findFindingsByCheck(findings, "linux-systemd-hardening")
		if len(hits) != 1 {
			t.Fatalf("expected 1 linux-systemd-hardening finding, got %+v", hits)
		}
		if hits[0].Severity != "MEDIUM" {
			t.Fatalf("expected MEDIUM (non-root user, Environment continuation ignored), got %q: %+v", hits[0].Severity, hits[0])
		}
		if !strings.Contains(hits[0].Detail, "NoNewPrivileges=yes") || !strings.Contains(hits[0].Detail, "ProtectSystem=strict") {
			t.Fatalf("expected missing NoNewPrivileges and ProtectSystem in detail: %q", hits[0].Detail)
		}
		if strings.Contains(hits[0].Detail, "PrivateTmp=yes") {
			t.Fatalf("PrivateTmp=yes was configured and must not be reported as missing: %q", hits[0].Detail)
		}
		assertNoSecretCanary(t, findings, canaryEnv, canaryExec)
	})

	t.Run("high_escalation_explicit_root_on_public_or_wildcard_listener", func(t *testing.T) {
		procRoot := setupFakeProc(t, 8102, "gateway", "1:name=systemd:/system.slice/gateway.service\n")
		unitPath := filepath.Join(t.TempDir(), "gateway.service")
		unitBody := "[Service]\nUser=root\nExecStart=/usr/local/bin/gateway\n"
		if err := os.WriteFile(unitPath, []byte(unitBody), 0o600); err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name     string
			bindings []string
			exposure string
			wantSev  string
		}{
			{"wildcard_ipv4", []string{"0.0.0.0:443"}, "network", "HIGH"},
			{"wildcard_ipv6", []string{"[::]:8443"}, "network", "HIGH"},
			{"public_ip", []string{"203.0.113.10:443"}, "internet", "HIGH"},
			{"loopback_no_escalation", []string{"127.0.0.1:8080"}, "loopback", "MEDIUM"},
			{"rfc1918_no_escalation", []string{"10.0.1.25:8080"}, "network", "MEDIUM"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				proc := model.ProcessInfo{
					PID:               8102,
					Name:              "gateway",
					ListeningPorts:    []uint32{443},
					ListeningBindings: tc.bindings,
					Exposure:          tc.exposure,
				}
				findings := AuditDeepHardening(host, []model.ProcessInfo{proc}, DeepHardeningOptions{
					ProcRoot:         procRoot,
					SystemdUnitPaths: map[string]string{"gateway.service": unitPath},
				})
				hits := findFindingsByCheck(findings, "linux-systemd-hardening")
				if len(hits) != 1 || hits[0].Severity != tc.wantSev {
					t.Fatalf("[%s] expected 1 %s finding, got %+v", tc.name, tc.wantSev, hits)
				}
			})
		}
	})

	t.Run("drop_in_overrides_and_directory_precedence", func(t *testing.T) {
		procRoot := setupFakeProc(t, 8103, "very-long-service-binary-name"[:15], "0::/system.slice/worker@1.service\n")
		etcDir := t.TempDir()
		usrDir := t.TempDir()

		// Base template unit in /usr/lib missing all hardening and running as root
		if err := os.WriteFile(filepath.Join(usrDir, "worker@.service"), []byte("[Service]\nUser=root\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Lower-priority drop-in in /usr/lib with weak ProtectSystem=no
		usrDrop := filepath.Join(usrDir, "worker@1.service.d")
		_ = os.MkdirAll(usrDrop, 0o755)
		_ = os.WriteFile(filepath.Join(usrDrop, "10-hardening.conf"), []byte("[Service]\nNoNewPrivileges=yes\nProtectSystem=no\nPrivateTmp=yes\n"), 0o600)

		// Higher-priority drop-in with SAME filename in /etc shadows /usr/lib and fully hardens the unit
		etcDrop := filepath.Join(etcDir, "worker@1.service.d")
		_ = os.MkdirAll(etcDrop, 0o755)
		_ = os.WriteFile(filepath.Join(etcDrop, "10-hardening.conf"), []byte("[Service]\nUser=worker\nNoNewPrivileges=yes\nProtectSystem=strict\nPrivateTmp=yes\n"), 0o600)

		proc := model.ProcessInfo{
			PID:               8103,
			Name:              "very-long-service-binary-name",
			ListeningBindings: []string{"0.0.0.0:9000"},
			Exposure:          "network",
		}
		findings := AuditDeepHardening(host, []model.ProcessInfo{proc}, DeepHardeningOptions{
			ProcRoot:        procRoot,
			SystemdUnitDirs: []string{etcDir, usrDir},
		})
		if hits := findFindingsByCheck(findings, "linux-systemd-hardening"); len(hits) != 0 {
			t.Fatalf("expected /etc drop-in to fully harden template unit, got %+v", hits)
		}

		// Adding a later lexicographical drop-in 20-disable.conf that sets ProtectSystem=no must re-trigger MEDIUM
		_ = os.WriteFile(filepath.Join(etcDrop, "20-disable.conf"), []byte("[Service]\nProtectSystem=no\n"), 0o600)
		findings2 := AuditDeepHardening(host, []model.ProcessInfo{proc}, DeepHardeningOptions{
			ProcRoot:        procRoot,
			SystemdUnitDirs: []string{etcDir, usrDir},
		})
		hits2 := findFindingsByCheck(findings2, "linux-systemd-hardening")
		if len(hits2) != 1 || hits2[0].Severity != "MEDIUM" {
			t.Fatalf("expected 20-disable.conf weakening ProtectSystem=no to fire MEDIUM, got %+v", hits2)
		}
	})

	t.Run("comm_mismatch_container_cgroup_and_size_cap", func(t *testing.T) {
		unitDir := t.TempDir()
		_ = os.WriteFile(filepath.Join(unitDir, "api.service"), []byte("[Service]\nUser=root\n"), 0o600)

		// 1. Mismatched /proc/<pid>/comm must be rejected
		procRootMismatch := setupFakeProc(t, 8104, "other-daemon", "0::/system.slice/api.service\n")
		hitsMismatch := findFindingsByCheck(AuditDeepHardening(host, []model.ProcessInfo{{
			PID: 8104, Name: "api", ListeningBindings: []string{"0.0.0.0:8080"},
		}}, DeepHardeningOptions{ProcRoot: procRootMismatch, SystemdUnitDirs: []string{unitDir}}), "linux-systemd-hardening")
		if len(hitsMismatch) != 0 {
			t.Fatalf("mismatched /proc/<pid>/comm must skip unit audit, got %+v", hitsMismatch)
		}

		// 2. Container cgroup must not match a systemd service unit
		procRootContainer := setupFakeProc(t, 8105, "node", "0::/system.slice/containerd.service/kubepods-burstable.slice/cri-containerd-abc123.scope\n")
		hitsContainer := findFindingsByCheck(AuditDeepHardening(host, []model.ProcessInfo{{
			PID: 8105, Name: "node",
		}}, DeepHardeningOptions{ProcRoot: procRootContainer, SystemdUnitDirs: []string{unitDir}}), "linux-systemd-hardening")
		if len(hitsContainer) != 0 {
			t.Fatalf("container cgroup must not match systemd service unit, got %+v", hitsContainer)
		}

		// 3. Oversized (> 256 KiB) unit file rejected cleanly
		bigDir := t.TempDir()
		bigUnit := "[Service]\nUser=root\n" + strings.Repeat("# pad\n", int(maxSystemdUnitReadBytes/6)+50)
		_ = os.WriteFile(filepath.Join(bigDir, "big.service"), []byte(bigUnit), 0o600)
		procRootBig := setupFakeProc(t, 8106, "bigsvc", "0::/system.slice/big.service\n")
		hitsBig := findFindingsByCheck(AuditDeepHardening(host, []model.ProcessInfo{{
			PID: 8106, Name: "bigsvc", ListeningBindings: []string{"0.0.0.0:8080"},
		}}, DeepHardeningOptions{ProcRoot: procRootBig, SystemdUnitDirs: []string{bigDir}}), "linux-systemd-hardening")
		if len(hitsBig) != 0 {
			t.Fatalf("oversized (>256 KiB) unit file must be skipped, got %+v", hitsBig)
		}
	})
}
