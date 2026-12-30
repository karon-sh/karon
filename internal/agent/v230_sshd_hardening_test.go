package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/karon-sh/karon/internal/model"
)

func v230SSHDPublicProc(pid int32, cmdline string) model.ProcessInfo {
	return model.ProcessInfo{
		PID:               pid,
		Name:              "sshd",
		Exe:               "/usr/sbin/sshd",
		Cmdline:           cmdline,
		ListeningPorts:    []uint32{22},
		ListeningBindings: []string{"0.0.0.0:22"},
		Exposure:          "network",
	}
}

func TestV230SSHDHardening_CLIOverrides(t *testing.T) {
	host := model.HostInfo{Hostname: "prod-ssh-01", OS: "linux"}

	t.Run("dash_o_PermitRootLogin_overrides_sshd_config_no_and_redacts_secrets", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "sshd_config")
		if err := os.WriteFile(cfgPath, []byte("PermitRootLogin no\nPasswordAuthentication no\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		canary := "CANARY_SSHD_CMDLINE_SECRET_4921"

		for _, tc := range []struct {
			name    string
			cmdline string
		}{
			{"equals_syntax", "/usr/sbin/sshd -D -o AuthorizedKeysCommand=/opt/fetch?key=" + canary + " -o PermitRootLogin=yes"},
			{"quoted_space_syntax", `/usr/sbin/sshd -D -o "PermitRootLogin yes" -o AuthorizedKeysCommand=` + canary},
			{"compact_flag_syntax", "/usr/sbin/sshd -D -oPermitRootLogin=yes --ignored=" + canary},
		} {
			t.Run(tc.name, func(t *testing.T) {
				proc := v230SSHDPublicProc(9001, tc.cmdline)
				findings := AuditDeepHardening(host, []model.ProcessInfo{proc}, DeepHardeningOptions{SSHDConfigPath: cfgPath})
				hits := findFindingsByCheck(findings, "linux-sshd-weak-config")
				if len(hits) != 1 || hits[0].Severity != "HIGH" {
					t.Fatalf("[%s] expected 1 HIGH PermitRootLogin finding, got %+v", tc.name, hits)
				}
				if !strings.Contains(hits[0].Detail, "sshd -o PermitRootLogin=yes") {
					t.Fatalf("[%s] expected sanitized CLI source in detail, got %q", tc.name, hits[0].Detail)
				}
				assertNoSecretCanary(t, findings, canary)
			})
		}
	})

	t.Run("dash_o_PasswordAuthentication_no_suppresses_config_and_implicit_default", func(t *testing.T) {
		dir := t.TempDir()
		cfgExplicitYes := filepath.Join(dir, "sshd_config_yes")
		if err := os.WriteFile(cfgExplicitYes, []byte("PermitRootLogin no\nPasswordAuthentication yes\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgOmitted := filepath.Join(dir, "sshd_config_omitted")
		if err := os.WriteFile(cfgOmitted, []byte("PermitRootLogin no\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name    string
			cfg     string
			cmdline string
		}{
			{"overrides_explicit_yes", cfgExplicitYes, "/usr/sbin/sshd -D -o PasswordAuthentication=no"},
			{"overrides_implicit_default", cfgOmitted, "/usr/sbin/sshd -D -oPasswordAuthentication=no"},
			{"first_dash_o_wins", cfgExplicitYes, `/usr/sbin/sshd -D -o "PasswordAuthentication no" -o PasswordAuthentication=yes`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				proc := v230SSHDPublicProc(9002, tc.cmdline)
				findings := AuditDeepHardening(host, []model.ProcessInfo{proc}, DeepHardeningOptions{SSHDConfigPath: tc.cfg})
				if hits := findFindingsByCheck(findings, "linux-sshd-weak-config"); len(hits) != 0 {
					t.Fatalf("[%s] expected -o PasswordAuthentication=no to suppress finding, got %+v", tc.name, hits)
				}
			})
		}
	})

	t.Run("per_process_cli_overrides_do_not_bleed_via_cache", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "sshd_config")
		if err := os.WriteFile(cfgPath, []byte("PermitRootLogin no\nPasswordAuthentication no\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		procs := []model.ProcessInfo{
			v230SSHDPublicProc(9010, "/usr/sbin/sshd -D -o PermitRootLogin=yes"),
			v230SSHDPublicProc(9011, "/usr/sbin/sshd -D"),
		}
		findings := AuditDeepHardening(host, procs, DeepHardeningOptions{SSHDConfigPath: cfgPath})
		hits := findFindingsByCheck(findings, "linux-sshd-weak-config")
		if len(hits) != 1 || hits[0].PID != 9010 || hits[0].Severity != "HIGH" {
			t.Fatalf("expected only PID 9010 to trigger HIGH from -o override, got %+v", hits)
		}
	})
}

func TestV230SSHDHardening_ImplicitDefaults(t *testing.T) {
	host := model.HostInfo{Hostname: "prod-ssh-02", OS: "linux"}

	t.Run("omitted_PasswordAuthentication_flags_MEDIUM_on_non_loopback_and_suppressed_on_loopback", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "sshd_config")
		// PermitRootLogin omitted (defaults to prohibit-password) and PermitEmptyPasswords omitted (defaults to no),
		// while PasswordAuthentication omitted (defaults to yes in upstream OpenSSH).
		if err := os.WriteFile(cfgPath, []byte("# Minimal upstream sshd_config\nPort 22\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		pubProc := v230SSHDPublicProc(9101, "/usr/sbin/sshd -D")
		pubHits := findFindingsByCheck(AuditDeepHardening(host, []model.ProcessInfo{pubProc}, DeepHardeningOptions{SSHDConfigPath: cfgPath}), "linux-sshd-weak-config")
		if len(pubHits) != 1 || pubHits[0].Severity != "MEDIUM" {
			t.Fatalf("expected 1 MEDIUM finding for omitted PasswordAuthentication on non-loopback listener, got %+v", pubHits)
		}
		if !strings.Contains(pubHits[0].Detail, "omits PasswordAuthentication") {
			t.Fatalf("expected implicit default explanation in detail, got %q", pubHits[0].Detail)
		}

		loopProc := pubProc
		loopProc.PID = 9102
		loopProc.ListeningBindings = []string{"127.0.0.1:22"}
		loopProc.Exposure = "loopback"
		loopHits := findFindingsByCheck(AuditDeepHardening(host, []model.ProcessInfo{loopProc}, DeepHardeningOptions{SSHDConfigPath: cfgPath}), "linux-sshd-weak-config")
		if len(loopHits) != 0 {
			t.Fatalf("expected loopback listener to suppress implicit PasswordAuthentication default, got %+v", loopHits)
		}
	})

	t.Run("AuthenticationMethods_publickey_suppresses_implicit_PasswordAuthentication", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "sshd_config")
		if err := os.WriteFile(cfgPath, []byte("AuthenticationMethods publickey\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		proc := v230SSHDPublicProc(9103, "/usr/sbin/sshd -D")
		if hits := findFindingsByCheck(AuditDeepHardening(host, []model.ProcessInfo{proc}, DeepHardeningOptions{SSHDConfigPath: cfgPath}), "linux-sshd-weak-config"); len(hits) != 0 {
			t.Fatalf("AuthenticationMethods publickey should suppress implicit password auth finding, got %+v", hits)
		}
	})
}

func TestV230SSHDHardening_EmptyPasswordsAndKbdInteractive(t *testing.T) {
	host := model.HostInfo{Hostname: "prod-ssh-03", OS: "linux"}

	t.Run("PermitEmptyPasswords_yes_flags_HIGH_via_config_and_cli", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "sshd_config")
		if err := os.WriteFile(cfgPath, []byte("PermitRootLogin no\nPasswordAuthentication no\nPermitEmptyPasswords yes\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		proc := v230SSHDPublicProc(9201, "/usr/sbin/sshd -D")
		hits := findFindingsByCheck(AuditDeepHardening(host, []model.ProcessInfo{proc}, DeepHardeningOptions{SSHDConfigPath: cfgPath}), "linux-sshd-weak-config")
		if len(hits) != 1 || hits[0].Severity != "HIGH" || !strings.Contains(hits[0].Title, "PermitEmptyPasswords") {
			t.Fatalf("expected 1 HIGH PermitEmptyPasswords finding, got %+v", hits)
		}

		// Also verify -o "PermitEmptyPasswords yes" overrides PermitEmptyPasswords no
		cfgSafe := filepath.Join(dir, "sshd_config_safe")
		if err := os.WriteFile(cfgSafe, []byte("PermitRootLogin no\nPasswordAuthentication no\nPermitEmptyPasswords no\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cliProc := v230SSHDPublicProc(9202, `/usr/sbin/sshd -D -o "PermitEmptyPasswords yes"`)
		cliHits := findFindingsByCheck(AuditDeepHardening(host, []model.ProcessInfo{cliProc}, DeepHardeningOptions{SSHDConfigPath: cfgSafe}), "linux-sshd-weak-config")
		if len(cliHits) != 1 || cliHits[0].Severity != "HIGH" || !strings.Contains(cliHits[0].Detail, "sshd -o PermitEmptyPasswords=yes") {
			t.Fatalf("expected 1 HIGH PermitEmptyPasswords CLI override finding, got %+v", cliHits)
		}
	})

	t.Run("KbdInteractiveAuthentication_and_ChallengeResponseAuthentication_yes_flag_MEDIUM", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			body    string
			wantKw  string
			wantHit bool
		}{
			{
				name:    "kbd_interactive_yes_with_password_no",
				body:    "PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication yes\n",
				wantKw:  "KbdInteractiveAuthentication",
				wantHit: true,
			},
			{
				name:    "challenge_response_alias_yes_with_password_no",
				body:    "PermitRootLogin no\nPasswordAuthentication no\nChallengeResponseAuthentication yes\n",
				wantKw:  "ChallengeResponseAuthentication",
				wantHit: true,
			},
			{
				name:    "first_match_wins_across_aliases_keeps_no",
				body:    "PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nChallengeResponseAuthentication yes\n",
				wantHit: false,
			},
			{
				name:    "use_pam_no_suppresses_kbd_interactive_pam_finding",
				body:    "PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication yes\nUsePAM no\n",
				wantHit: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfgPath := filepath.Join(t.TempDir(), "sshd_config")
				if err := os.WriteFile(cfgPath, []byte(tc.body), 0o600); err != nil {
					t.Fatal(err)
				}
				proc := v230SSHDPublicProc(9203, "/usr/sbin/sshd -D")
				hits := findFindingsByCheck(AuditDeepHardening(host, []model.ProcessInfo{proc}, DeepHardeningOptions{SSHDConfigPath: cfgPath}), "linux-sshd-weak-config")
				if !tc.wantHit {
					if len(hits) != 0 {
						t.Fatalf("[%s] expected 0 findings, got %+v", tc.name, hits)
					}
					return
				}
				if len(hits) != 1 || hits[0].Severity != "MEDIUM" {
					t.Fatalf("[%s] expected 1 MEDIUM finding, got %+v", tc.name, hits)
				}
				if !strings.Contains(hits[0].Title, tc.wantKw) || !strings.Contains(hits[0].Detail, "PAM password authentication") {
					t.Fatalf("[%s] expected %s and PAM explanation in finding, got %+v", tc.name, tc.wantKw, hits[0])
				}
			})
		}
	})
}

func TestV230SSHDHardening_HighRiskMatchBlocksAndIncludes(t *testing.T) {
	host := model.HostInfo{Hostname: "prod-ssh-04", OS: "linux"}

	t.Run("high_risk_match_blocks_detected_and_safe_narrow_blocks_ignored", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			body        string
			wantCount   int
			wantSev     string
			wantContain string
		}{
			{
				name: "match_user_root_permit_root_yes",
				body: strings.Join([]string{
					"PermitRootLogin no",
					"PasswordAuthentication no",
					"Match User root",
					"  PermitRootLogin yes",
				}, "\n"),
				wantCount:   1,
				wantSev:     "HIGH",
				wantContain: "Match User root",
			},
			{
				name: "match_user_list_containing_root",
				body: strings.Join([]string{
					"PermitRootLogin no",
					"PasswordAuthentication no",
					"Match User ops,root",
					"  PermitRootLogin yes",
				}, "\n"),
				wantCount:   1,
				wantSev:     "HIGH",
				wantContain: "Match User ops,root",
			},
			{
				name: "match_user_wildcard_permit_root_yes",
				body: strings.Join([]string{
					"PermitRootLogin no",
					"PasswordAuthentication no",
					"Match User *",
					"  PermitRootLogin yes",
				}, "\n"),
				wantCount:   1,
				wantSev:     "HIGH",
				wantContain: "Match User *",
			},
			{
				name: "match_address_ipv4_all_password_yes",
				body: strings.Join([]string{
					"PermitRootLogin no",
					"PasswordAuthentication no",
					"Match Address 0.0.0.0/0",
					"  PasswordAuthentication yes",
				}, "\n"),
				wantCount:   1,
				wantSev:     "MEDIUM",
				wantContain: "Match Address 0.0.0.0/0",
			},
			{
				name: "match_address_ipv6_all_empty_passwords_yes",
				body: strings.Join([]string{
					"PermitRootLogin no",
					"PasswordAuthentication no",
					"Match Address ::/0",
					"  PermitEmptyPasswords yes",
				}, "\n"),
				wantCount:   1,
				wantSev:     "HIGH",
				wantContain: "Match Address ::/0",
			},
			{
				name: "match_address_star_kbd_interactive_yes",
				body: strings.Join([]string{
					"PermitRootLogin no",
					"PasswordAuthentication no",
					"Match Address *",
					"  KbdInteractiveAuthentication yes",
				}, "\n"),
				wantCount:   1,
				wantSev:     "MEDIUM",
				wantContain: "Match Address *",
			},
			{
				name: "match_host_star_permit_root_yes",
				body: strings.Join([]string{
					"PermitRootLogin no",
					"PasswordAuthentication no",
					"Match Host *",
					"  PermitRootLogin yes",
				}, "\n"),
				wantCount:   1,
				wantSev:     "HIGH",
				wantContain: "Match Host *",
			},
			{
				name: "safe_match_address_loopback_ignored",
				body: strings.Join([]string{
					"PermitRootLogin no",
					"PasswordAuthentication no",
					"Match Address 127.0.0.1",
					"  PasswordAuthentication yes",
					"  PermitRootLogin yes",
				}, "\n"),
				wantCount: 0,
			},
			{
				name: "safe_match_address_rfc1918_ignored",
				body: strings.Join([]string{
					"PermitRootLogin no",
					"PasswordAuthentication no",
					"Match Address 10.0.0.0/8",
					"  PasswordAuthentication yes",
				}, "\n"),
				wantCount: 0,
			},
			{
				name: "safe_match_user_deploy_ignored",
				body: strings.Join([]string{
					"PermitRootLogin no",
					"PasswordAuthentication no",
					"Match User deploy",
					"  PermitRootLogin yes",
					"  PasswordAuthentication yes",
				}, "\n"),
				wantCount: 0,
			},
			{
				name: "safe_match_user_root_scoped_to_loopback_ignored",
				body: strings.Join([]string{
					"PermitRootLogin no",
					"PasswordAuthentication no",
					"Match User root Address 127.0.0.1",
					"  PermitRootLogin yes",
				}, "\n"),
				wantCount: 0,
			},
			{
				name: "safe_match_user_negated_root_ignored",
				body: strings.Join([]string{
					"PermitRootLogin no",
					"PasswordAuthentication no",
					"Match User !root,*",
					"  PermitRootLogin yes",
				}, "\n"),
				wantCount: 0,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfgPath := filepath.Join(t.TempDir(), "sshd_config")
				if err := os.WriteFile(cfgPath, []byte(tc.body), 0o600); err != nil {
					t.Fatal(err)
				}
				proc := v230SSHDPublicProc(9301, "/usr/sbin/sshd -D")
				hits := findFindingsByCheck(AuditDeepHardening(host, []model.ProcessInfo{proc}, DeepHardeningOptions{SSHDConfigPath: cfgPath}), "linux-sshd-weak-config")
				if len(hits) != tc.wantCount {
					t.Fatalf("[%s] expected %d findings, got %d: %+v", tc.name, tc.wantCount, len(hits), hits)
				}
				if tc.wantCount > 0 {
					if hits[0].Severity != tc.wantSev {
						t.Fatalf("[%s] expected severity %s, got %s", tc.name, tc.wantSev, hits[0].Severity)
					}
					if tc.wantContain != "" && !strings.Contains(hits[0].Title, tc.wantContain) {
						t.Fatalf("[%s] expected %q in title %q", tc.name, tc.wantContain, hits[0].Title)
					}
				}
			})
		}
	})

	t.Run("include_inside_match_blocks_and_bounds_enforced", func(t *testing.T) {
		// 1. Include inside Match User root applies PermitRootLogin yes -> HIGH,
		//    and cycle back to sshd_config is guarded cleanly.
		dir := t.TempDir()
		dropDir := filepath.Join(dir, "sshd_config.d")
		if err := os.MkdirAll(dropDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dropDir, "root_allow.conf"), []byte("Include ../sshd_config\nPermitRootLogin yes\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dropDir, "narrow_escape.conf"), []byte("Match all\nPasswordAuthentication yes\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(dir, "sshd_config")
		body := strings.Join([]string{
			"PermitRootLogin no",
			"PasswordAuthentication no",
			"Match Address 127.0.0.1",
			"  Include sshd_config.d/narrow_escape.conf",
			"Match User root",
			"  Include sshd_config.d/root_allow.conf",
		}, "\n")
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		proc := v230SSHDPublicProc(9401, "/usr/sbin/sshd -D")
		hits := findFindingsByCheck(AuditDeepHardening(host, []model.ProcessInfo{proc}, DeepHardeningOptions{SSHDConfigPath: cfgPath}), "linux-sshd-weak-config")
		if len(hits) != 1 || hits[0].Severity != "HIGH" {
			t.Fatalf("expected only HIGH from Include inside Match User root (narrow Match all must not escape), got %+v", hits)
		}

		// 2. Depth-2 cap enforced inside Match Include chain (depth 3 ignored)
		dirDepth := t.TempDir()
		_ = os.WriteFile(filepath.Join(dirDepth, "sshd_config"), []byte("PermitRootLogin no\nPasswordAuthentication no\nMatch User root\n  Include m1.conf\n"), 0o600)
		_ = os.WriteFile(filepath.Join(dirDepth, "m1.conf"), []byte("Include m2.conf\n"), 0o600)
		_ = os.WriteFile(filepath.Join(dirDepth, "m2.conf"), []byte("Include m3.conf\n"), 0o600)
		_ = os.WriteFile(filepath.Join(dirDepth, "m3.conf"), []byte("PermitRootLogin yes\n"), 0o600)
		if depthHits := findFindingsByCheck(AuditDeepHardening(host, []model.ProcessInfo{proc}, DeepHardeningOptions{SSHDConfigPath: filepath.Join(dirDepth, "sshd_config")}), "linux-sshd-weak-config"); len(depthHits) != 0 {
			t.Fatalf("depth-3 Include inside Match block must be ignored, got %+v", depthHits)
		}

		// 3. 256 KiB size cap enforced on included file inside Match block
		dirSize := t.TempDir()
		bigInclude := strings.Repeat("# padding\n", int(maxSSHDConfigReadBytes/10)+50) + "PermitRootLogin yes\n"
		_ = os.WriteFile(filepath.Join(dirSize, "big.conf"), []byte(bigInclude), 0o600)
		_ = os.WriteFile(filepath.Join(dirSize, "sshd_config"), []byte("PermitRootLogin no\nPasswordAuthentication no\nMatch User root\n  Include big.conf\n"), 0o600)
		if sizeHits := findFindingsByCheck(AuditDeepHardening(host, []model.ProcessInfo{proc}, DeepHardeningOptions{SSHDConfigPath: filepath.Join(dirSize, "sshd_config")}), "linux-sshd-weak-config"); len(sizeHits) != 0 {
			t.Fatalf("oversized (>256 KiB) Include inside Match block must be skipped, got %+v", sizeHits)
		}

		// 4. 64-file cap enforced across Match Include glob
		dir64 := t.TempDir()
		drop64 := filepath.Join(dir64, "m.d")
		_ = os.MkdirAll(drop64, 0o755)
		for i := 1; i <= 65; i++ {
			c := "# noop\n"
			if i == 65 {
				c = "PermitRootLogin yes\n"
			}
			_ = os.WriteFile(filepath.Join(drop64, fmt.Sprintf("%03d.conf", i)), []byte(c), 0o600)
		}
		_ = os.WriteFile(filepath.Join(dir64, "sshd_config"), []byte("PermitRootLogin no\nPasswordAuthentication no\nMatch User root\n  Include m.d/*.conf\n"), 0o600)
		if capHits := findFindingsByCheck(AuditDeepHardening(host, []model.ProcessInfo{proc}, DeepHardeningOptions{SSHDConfigPath: filepath.Join(dir64, "sshd_config")}), "linux-sshd-weak-config"); len(capHits) != 0 {
			t.Fatalf("65th file in Match Include glob must be skipped by 64-file cap, got %+v", capHits)
		}
	})
}
