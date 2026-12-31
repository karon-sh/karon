package agent

import (
	"crypto/rand"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/karon-sh/karon/internal/model"
)

func buildSyntheticDHParamPEM(t *testing.T, bitLen int) []byte {
	t.Helper()
	p := new(big.Int).SetBit(new(big.Int), bitLen-1, 1)
	p.SetBit(p, 0, 1) // odd modulus of exact bitLen
	if bitLen > 16 {
		rnd, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), uint(bitLen-2)))
		if err != nil {
			t.Fatalf("rand.Int: %v", err)
		}
		p.Or(p, rnd)
		p.SetBit(p, bitLen-1, 1)
		p.SetBit(p, 0, 1)
	}
	return encodeDHParamPEM(t, p, big.NewInt(2))
}

func encodeDHParamPEM(t *testing.T, p, g *big.Int) []byte {
	t.Helper()
	type dhSeq struct {
		P *big.Int
		G *big.Int
	}
	der, err := asn1.Marshal(dhSeq{P: p, G: g})
	if err != nil {
		t.Fatalf("asn1.Marshal DH params: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "DH PARAMETERS", Bytes: der})
}

// RFC 5114 Section 2.3 (Group 24: 2048-bit MODP Group with 256-bit Prime Order Subgroup).
const rfc5114Group24PrimeHex = "" +
	"87A8E61DB4B6663CFFBBD19C651959998CEEF608660DD0F25D2CEED4435E3B00" +
	"E00DF8F1D61957D4FAF7DF4561B2AA3016C3D91134096FAA3BF4296D830E9A7C" +
	"209E0C6497517ABD5A8A9D306BCF67ED91F9E6725B4758C022E0B1EF4275BF7B" +
	"6C5BFC11D45F9088B941F54EB1E59BB8BC39A0BF12307F5C4FDB70C581B23F76" +
	"B63ACAE1CAA6B7902D52526735488A0EF13C6D9A51BFA4AB3AD8347796524D8E" +
	"F6A167B5A41825D967E144E5140564251CCACB83E6B486F6B3CA3F7971506026" +
	"C0B857F689962856DED4010ABD0BE621C3A3960A54E710C375F26375D7014103" +
	"A4B54330C198AF126116D2276E11715F693877FAD7EF09CADB094AE91E1A1597"

func TestEO14412SSHAudit_ACAG01(t *testing.T) {
	host := model.HostInfo{Hostname: "bastion-01", OS: "linux"}

	t.Run("detects_dsa_deprecated_dh_and_accelerated_ecc_without_reading_private_keys", func(t *testing.T) {
		etcDir := t.TempDir()
		sshDir := filepath.Join(etcDir, "ssh")
		if err := os.MkdirAll(sshDir, 0o700); err != nil {
			t.Fatal(err)
		}

		// Plant private keys with canary secrets that MUST NEVER be read or leaked.
		privateCanary := "CANARY_SSH_HOST_PRIVATE_KEY_9911"
		mustWriteFile(t, filepath.Join(sshDir, "ssh_host_dsa_key"), "-----BEGIN OPENSSH PRIVATE KEY-----\n"+privateCanary+"\n")
		mustWriteFile(t, filepath.Join(sshDir, "ssh_host_ed25519_key"), "-----BEGIN OPENSSH PRIVATE KEY-----\n"+privateCanary+"\n")

		// Public keys (.pub) are read-only safe.
		mustWriteFile(t, filepath.Join(sshDir, "ssh_host_dsa_key.pub"), "ssh-dss AAAAB3NzaC1kc3MAAACB synthetic-dsa\n")
		mustWriteFile(t, filepath.Join(sshDir, "ssh_host_ed25519_key.pub"), "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI synthetic-ed25519\n")

		cfgPath := filepath.Join(sshDir, "sshd_config")
		mustWriteFile(t, cfgPath, `
PermitRootLogin no
PasswordAuthentication no
HostKeyAlgorithms +ssh-dss
KexAlgorithms +diffie-hellman-group14-sha1
KexAlgorithms curve25519-sha256
`)

		proc := model.ProcessInfo{
			PID:               2201,
			Name:              "sshd",
			Exe:               "/usr/sbin/sshd",
			Cmdline:           "/usr/sbin/sshd -D",
			ListeningPorts:    []uint32{22},
			ListeningBindings: []string{"0.0.0.0:22"},
			Exposure:          "internet",
		}
		findings := AuditDeepHardening(host, []model.ProcessInfo{proc}, DeepHardeningOptions{HostEtc: etcDir})

		dsaHits := findFindingsByCheck(findings, "eo14412-ssh-dsa")
		if len(dsaHits) != 1 || dsaHits[0].Severity != "CRITICAL" {
			t.Fatalf("expected 1 CRITICAL eo14412-ssh-dsa finding, got %+v", dsaHits)
		}
		dhHits := findFindingsByCheck(findings, "eo14412-ssh-deprecated-dh")
		if len(dhHits) != 1 || dhHits[0].Severity != "CRITICAL" {
			t.Fatalf("expected 1 CRITICAL eo14412-ssh-deprecated-dh finding, got %+v", dhHits)
		}
		eccHits := findFindingsByCheck(findings, "eo14412-ssh-accelerated-ecc")
		if len(eccHits) != 1 || eccHits[0].Severity != "HIGH" {
			t.Fatalf("expected 1 HIGH eo14412-ssh-accelerated-ecc finding, got %+v", eccHits)
		}
		assertNoSecretCanary(t, findings, privateCanary)
	})

	t.Run("hybrid_pqc_kex_and_clean_keys_suppress_accelerated_ecc_and_negations_work", func(t *testing.T) {
		etcDir := t.TempDir()
		sshDir := filepath.Join(etcDir, "ssh")
		if err := os.MkdirAll(sshDir, 0o700); err != nil {
			t.Fatal(err)
		}
		mustWriteFile(t, filepath.Join(sshDir, "ssh_host_ecdsa_key.pub"), "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQ= interim-bridge\n")
		mustWriteFile(t, filepath.Join(sshDir, "ssh_host_rsa_key.pub"), "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ== interim-rsa\n")
		cfgPath := filepath.Join(sshDir, "sshd_config")
		mustWriteFile(t, cfgPath, `
PermitRootLogin no
PasswordAuthentication no
HostKeyAlgorithms -ssh-dss
KexAlgorithms mlkem768x25519-sha256,curve25519-sha256
`)

		proc := model.ProcessInfo{PID: 2202, Name: "sshd", Exe: "/usr/sbin/sshd", Cmdline: "/usr/sbin/sshd -D"}
		findings := AuditDeepHardening(host, []model.ProcessInfo{proc}, DeepHardeningOptions{HostEtc: etcDir})

		for _, id := range []string{"eo14412-ssh-dsa", "eo14412-ssh-deprecated-dh", "eo14412-ssh-accelerated-ecc"} {
			if hits := findFindingsByCheck(findings, id); len(hits) != 0 {
				t.Errorf("expected 0 %s findings on clean hybrid-PQC config, got %+v", id, hits)
			}
		}
	})

	t.Run("ssh_group1_sha256_and_cli_override_and_nistp256_pub_key", func(t *testing.T) {
		etcDir := t.TempDir()
		sshDir := filepath.Join(etcDir, "ssh")
		if err := os.MkdirAll(sshDir, 0o700); err != nil {
			t.Fatal(err)
		}
		mustWriteFile(t, filepath.Join(sshDir, "ssh_host_ecdsa_key.pub"), "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY= p256-key\n")
		mustWriteFile(t, filepath.Join(sshDir, "sshd_config"), "PermitRootLogin no\nPasswordAuthentication no\n")

		proc := model.ProcessInfo{
			PID:     2203,
			Name:    "sshd",
			Exe:     "/usr/sbin/sshd",
			Cmdline: "/usr/sbin/sshd -D -o KexAlgorithms=diffie-hellman-group1-sha256 -o PubkeyAcceptedKeyTypes=+ssh-dss",
		}
		findings := AuditDeepHardening(host, []model.ProcessInfo{proc}, DeepHardeningOptions{HostEtc: etcDir})
		if hits := findFindingsByCheck(findings, "eo14412-ssh-dsa"); len(hits) != 1 {
			t.Fatalf("expected 1 eo14412-ssh-dsa from CLI -o PubkeyAcceptedKeyTypes=+ssh-dss, got %+v", hits)
		}
		if hits := findFindingsByCheck(findings, "eo14412-ssh-deprecated-dh"); len(hits) != 1 {
			t.Fatalf("expected 1 eo14412-ssh-deprecated-dh for diffie-hellman-group1-sha256, got %+v", hits)
		}
		if hits := findFindingsByCheck(findings, "eo14412-ssh-accelerated-ecc"); len(hits) != 1 {
			t.Fatalf("expected 1 eo14412-ssh-accelerated-ecc from nistp256 .pub host key, got %+v", hits)
		}
	})
}

func TestEO14412IPsecAudit_ACAG02(t *testing.T) {
	host := model.HostInfo{Hostname: "vpn-gw-01", OS: "linux"}

	t.Run("detects_rfc5114_dh22_24_weak_modp_and_accelerated_ecc_never_reads_secrets", func(t *testing.T) {
		etcDir := t.TempDir()
		secretCanary := "CANARY_IPSEC_PSK_SECRET_7741"

		// Plant sensitive secret files and private key stores that MUST NEVER be read.
		mustWriteFile(t, filepath.Join(etcDir, "ipsec.secrets"), `: PSK "`+secretCanary+`"`+"\nproposals = aes256-sha256-modp1024\n")
		mustWriteFile(t, filepath.Join(etcDir, "swanctl", "swanctl.secrets"), "ike-psk = "+secretCanary+"\n")
		mustWriteFile(t, filepath.Join(etcDir, "swanctl", "private", "gw.pem"), secretCanary+"\n")
		mustWriteFile(t, filepath.Join(etcDir, "ipsec.d", "private", "gw.key"), secretCanary+"\n")

		// Real strongSwan and Libreswan config files.
		mustWriteFile(t, filepath.Join(etcDir, "swanctl", "swanctl.conf"), `
connections {
  site-legacy {
    proposals = aes256-sha256-modp2048s256
    children {
      net {
        esp_proposals = aes256-sha256-ecp256
      }
    }
  }
}
include conf.d/*.conf
`)
		mustWriteFile(t, filepath.Join(etcDir, "swanctl", "conf.d", "partner.conf"), `
connections {
  partner {
    proposals = aes256-sha256-dh22
  }
}
`)
		mustWriteFile(t, filepath.Join(etcDir, "ipsec.conf"), `
conn legacy-tunnel
    ike=aes256-sha1-modp1024!
    esp=aes256-sha256-curve25519
`)

		procs := []model.ProcessInfo{{PID: 3100, Name: "charon", Exe: "/usr/lib/ipsec/charon", AppName: "vpn-gateway"}}
		findings := AuditDeepHardening(host, procs, DeepHardeningOptions{HostEtc: etcDir})

		depHits := findFindingsByCheck(findings, "eo14412-ike-deprecated-dh")
		if len(depHits) != 3 {
			t.Fatalf("expected 3 CRITICAL eo14412-ike-deprecated-dh findings (swanctl.conf, partner.conf, ipsec.conf), got %d: %+v", len(depHits), depHits)
		}
		for _, h := range depHits {
			if h.Severity != "CRITICAL" {
				t.Errorf("expected CRITICAL severity for %+v", h)
			}
		}

		eccHits := findFindingsByCheck(findings, "eo14412-ike-accelerated-ecc")
		if len(eccHits) != 2 {
			t.Fatalf("expected 2 HIGH eo14412-ike-accelerated-ecc findings (swanctl.conf, ipsec.conf), got %d: %+v", len(eccHits), eccHits)
		}
		for _, h := range eccHits {
			if h.Severity != "HIGH" {
				t.Errorf("expected HIGH severity for %+v", h)
			}
		}
		assertNoSecretCanary(t, findings, secretCanary)
	})

	t.Run("ecp384_ecp521_and_mlkem_hybrid_produce_zero_false_positives", func(t *testing.T) {
		etcDir := t.TempDir()
		mustWriteFile(t, filepath.Join(etcDir, "swanctl", "swanctl.conf"), `
connections {
  pqc-hybrid {
    proposals = aes256gcm16-prfsha384-ecp256-ke1_mlkem768
    children {
      net {
        esp_proposals = aes256gcm16-ecp384
      }
    }
  }
}
`)
		mustWriteFile(t, filepath.Join(etcDir, "ipsec.conf"), `
conn modern-bridge
    ike=aes256-sha384-modp2048,aes256-sha512-ecp521
    esp=aes256gcm16-dh20
`)
		findings := AuditDeepHardening(host, nil, DeepHardeningOptions{HostEtc: etcDir})
		if hits := findFindingsByCheck(findings, "eo14412-ike-deprecated-dh"); len(hits) != 0 {
			t.Errorf("unexpected eo14412-ike-deprecated-dh false positive: %+v", hits)
		}
		if hits := findFindingsByCheck(findings, "eo14412-ike-accelerated-ecc"); len(hits) != 0 {
			t.Errorf("unexpected eo14412-ike-accelerated-ecc false positive: %+v", hits)
		}
	})
}

func TestEO14412TLSDHAudit_ACAG03(t *testing.T) {
	host := model.HostInfo{Hostname: "edge-lb-01", OS: "linux"}

	t.Run("nginx_1024bit_and_rfc5114_group24_and_haproxy_weak_dh_trigger_critical", func(t *testing.T) {
		etcDir := t.TempDir()

		// 1. 1024-bit DH param PEM for nginx
		dh1024Path := filepath.Join(etcDir, "nginx", "dh1024.pem")
		if err := os.MkdirAll(filepath.Dir(dh1024Path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dh1024Path, buildSyntheticDHParamPEM(t, 1024), 0o600); err != nil {
			t.Fatal(err)
		}
		mustWriteFile(t, filepath.Join(etcDir, "nginx", "nginx.conf"), fmt.Sprintf(`
http {
    ssl_dhparam %s;
    include conf.d/*.conf;
}
`, dh1024Path))

		// 2. RFC 5114 Group 24 (2048-bit prime, deprecated small-subgroup) in conf.d
		g24Bytes, err := hex.DecodeString(rfc5114Group24PrimeHex)
		if err != nil {
			t.Fatal(err)
		}
		dhG24Path := filepath.Join(etcDir, "nginx", "dh-rfc5114-g24.pem")
		if err := os.WriteFile(dhG24Path, encodeDHParamPEM(t, new(big.Int).SetBytes(g24Bytes), big.NewInt(2)), 0o600); err != nil {
			t.Fatal(err)
		}
		mustWriteFile(t, filepath.Join(etcDir, "nginx", "conf.d", "rfc5114.conf"), fmt.Sprintf("server {\n  ssl_dhparam %s;\n}\n", dhG24Path))

		// 3. HAProxy tune.ssl.default-dh-param 1024
		mustWriteFile(t, filepath.Join(etcDir, "haproxy", "haproxy.cfg"), `
global
    tune.ssl.default-dh-param 1024
`)

		procs := []model.ProcessInfo{
			{PID: 4001, Name: "nginx", Runtime: "nginx", AppName: "edge-nginx"},
			{PID: 4002, Name: "haproxy", Runtime: "haproxy", AppName: "edge-haproxy"},
		}
		findings := AuditDeepHardening(host, procs, DeepHardeningOptions{HostEtc: etcDir})
		hits := findFindingsByCheck(findings, "eo14412-tls-weak-dh")
		if len(hits) != 3 {
			t.Fatalf("expected 3 CRITICAL eo14412-tls-weak-dh findings (1024-bit nginx, RFC 5114 group 24 nginx, 1024-bit HAProxy), got %d: %+v", len(hits), hits)
		}
		for _, h := range hits {
			if h.Severity != "CRITICAL" {
				t.Errorf("expected CRITICAL severity, got %+v", h)
			}
		}
	})

	t.Run("clean_2048bit_and_4096bit_dh_params_and_haproxy_2048_produce_zero_findings", func(t *testing.T) {
		etcDir := t.TempDir()
		dh2048Path := filepath.Join(etcDir, "nginx", "dh2048.pem")
		dh4096Path := filepath.Join(etcDir, "nginx", "dh4096.pem")
		if err := os.MkdirAll(filepath.Dir(dh2048Path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dh2048Path, buildSyntheticDHParamPEM(t, 2048), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dh4096Path, buildSyntheticDHParamPEM(t, 4096), 0o600); err != nil {
			t.Fatal(err)
		}
		mustWriteFile(t, filepath.Join(etcDir, "nginx", "nginx.conf"), fmt.Sprintf(`
http {
    ssl_dhparam %s;
    ssl_ciphers HIGH:!aNULL:!MD5:!EXPORT:!DHE-DSS;
    include conf.d/*.conf;
}
`, dh2048Path))
		mustWriteFile(t, filepath.Join(etcDir, "nginx", "conf.d", "site.conf"), fmt.Sprintf("server {\n  ssl_dhparam %s;\n}\n", dh4096Path))
		mustWriteFile(t, filepath.Join(etcDir, "haproxy", "haproxy.cfg"), `
global
    tune.ssl.default-dh-param 2048
    ssl-default-bind-ciphers ECDHE-ECDSA-AES256-GCM-SHA384:!EXPORT
`)

		findings := AuditDeepHardening(host, nil, DeepHardeningOptions{HostEtc: etcDir})
		if hits := findFindingsByCheck(findings, "eo14412-tls-weak-dh"); len(hits) != 0 {
			t.Fatalf("expected 0 eo14412-tls-weak-dh findings on clean 2048/4096-bit DH configs, got %+v", hits)
		}
	})
}

func TestEO14412SafetyCapsAndSymlinkEscapeProtection_ACAG06(t *testing.T) {
	host := model.HostInfo{Hostname: "cap-host", OS: "linux"}

	t.Run("rejects_oversized_configs_and_deep_or_cyclic_includes", func(t *testing.T) {
		etcDir := t.TempDir()
		// Oversized swanctl.conf (>256 KiB) must be skipped safely
		oversized := strings.Repeat("# padding\n", 30000) + "proposals = aes256-sha256-modp1024\n"
		mustWriteFile(t, filepath.Join(etcDir, "swanctl", "swanctl.conf"), oversized)

		// Depth 3 include in ipsec.conf must not be traversed (depth limit = 2).
		// Place included chain in a subdirectory so top-level ipsec.d/*.conf glob does not pick up d3.conf directly.
		mustWriteFile(t, filepath.Join(etcDir, "ipsec.conf"), "include ipsec.d/nested/d1.conf\n")
		mustWriteFile(t, filepath.Join(etcDir, "ipsec.d", "nested", "d1.conf"), "include d2.conf\ninclude ../../ipsec.conf\n")
		mustWriteFile(t, filepath.Join(etcDir, "ipsec.d", "nested", "d2.conf"), "include d3.conf\n")
		mustWriteFile(t, filepath.Join(etcDir, "ipsec.d", "nested", "d3.conf"), "ike=aes256-sha256-dh22\n")

		findings := AuditDeepHardening(host, nil, DeepHardeningOptions{HostEtc: etcDir})
		if hits := findFindingsByCheck(findings, "eo14412-ike-deprecated-dh"); len(hits) != 0 {
			t.Fatalf("expected oversized and depth-3 configs to be ignored, got %+v", hits)
		}
	})

	t.Run("symlink_pointing_to_ipsec_secrets_or_private_key_is_blocked", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink test skipped on Windows")
		}
		etcDir := t.TempDir()
		secretsPath := filepath.Join(etcDir, "ipsec.secrets")
		mustWriteFile(t, secretsPath, "ike=aes256-sha256-dh22\n")
		if err := os.MkdirAll(filepath.Join(etcDir, "ipsec.d"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(secretsPath, filepath.Join(etcDir, "ipsec.d", "link.conf")); err != nil {
			t.Fatal(err)
		}

		sshDir := filepath.Join(etcDir, "ssh")
		privKey := filepath.Join(sshDir, "ssh_host_dsa_key")
		mustWriteFile(t, privKey, "ssh-dss PRIVATE_KEY_CANARY_8821\n")
		if err := os.Symlink(privKey, filepath.Join(sshDir, "ssh_host_evil_key.pub")); err != nil {
			t.Fatal(err)
		}

		findings := AuditDeepHardening(host, nil, DeepHardeningOptions{HostEtc: etcDir})
		if hits := findFindingsByCheck(findings, "eo14412-ike-deprecated-dh"); len(hits) != 0 {
			t.Fatalf("symlink to ipsec.secrets must NEVER be read: %+v", hits)
		}
		if hits := findFindingsByCheck(findings, "eo14412-ssh-dsa"); len(hits) != 0 {
			t.Fatalf("symlink to ssh_host_dsa_key private key must NEVER be read: %+v", hits)
		}
		assertNoSecretCanary(t, findings, "PRIVATE_KEY_CANARY_8821")
	})
}

func FuzzParseIKEConfigDirectives(f *testing.F) {
	f.Add([]byte("proposals = aes256-sha256-modp2048s256, aes256-sha256-ecp256\n"))
	f.Add([]byte("ike=aes256-sha1-dh22!\nesp=aes128-sha256-curve25519-ke1_mlkem768\n"))
	f.Add([]byte("include conf.d/*.conf\n# comment\n"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > int(maxEO14412ConfigBytes) {
			return
		}
		_ = parseIKEConfigDirectives(data)
	})
}

func FuzzInspectDHParamPEMData(f *testing.F) {
	f.Add([]byte("-----BEGIN DH PARAMETERS-----\nMEYCQQ==\n-----END DH PARAMETERS-----\n"))
	f.Add([]byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"))
	f.Add([]byte("not pem data"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > int(maxEO14412DHParamBytes) {
			return
		}
		_ = inspectDHParamPEMData(data)
	})
}
