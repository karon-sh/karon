package agent

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func TestNormalizeLandlockMode(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", LandlockModeAuto, false},
		{"auto", LandlockModeAuto, false},
		{" AUTO ", LandlockModeAuto, false},
		{"strict", LandlockModeStrict, false},
		{" STRICT ", LandlockModeStrict, false},
		{"off", LandlockModeOff, false},
		{" Off ", LandlockModeOff, false},
		{"enforcing", "", true},
		{"permissive", "", true},
		{"true", "", true},
	}
	for _, tc := range cases {
		got, err := NormalizeLandlockMode(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("NormalizeLandlockMode(%q) = %q, nil; want error", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("NormalizeLandlockMode(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
}

func TestLoadConfigLandlockPrecedenceAndValidation(t *testing.T) {
	// 1. Default config uses auto mode and empty allow_read.
	def := DefaultConfig()
	if def.Landlock.Mode != LandlockModeAuto || len(def.Landlock.AllowRead) != 0 {
		t.Fatalf("unexpected default landlock config: %+v", def.Landlock)
	}

	// 2. YAML config sets mode + allow_read.
	cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
	yamlBody := `
landlock:
  mode: strict
  allow_read:
    - /data/service-a
    - /data/service-b
`
	if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("KARON_LANDLOCK", "")
	t.Setenv("KARON_LANDLOCK_ALLOW_READ", "")
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig YAML: %v", err)
	}
	if cfg.Landlock.Mode != LandlockModeStrict {
		t.Fatalf("YAML mode = %q, want strict", cfg.Landlock.Mode)
	}
	wantAllow := []string{"/data/service-a", "/data/service-b"}
	if !slices.Equal(cfg.Landlock.AllowRead, wantAllow) {
		t.Fatalf("YAML allow_read = %v, want %v", cfg.Landlock.AllowRead, wantAllow)
	}

	// 3. Env overrides YAML mode and merges allow_read deterministically.
	t.Setenv("KARON_LANDLOCK", "off")
	t.Setenv("KARON_LANDLOCK_ALLOW_READ", "/data/service-b, /data/service-c")
	cfg, err = LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig env override: %v", err)
	}
	if cfg.Landlock.Mode != LandlockModeOff {
		t.Fatalf("env mode = %q, want off", cfg.Landlock.Mode)
	}
	wantMerged := []string{"/data/service-a", "/data/service-b", "/data/service-c"}
	if !slices.Equal(cfg.Landlock.AllowRead, wantMerged) {
		t.Fatalf("merged allow_read = %v, want %v", cfg.Landlock.AllowRead, wantMerged)
	}

	// 4. Invalid env mode fails validation.
	t.Setenv("KARON_LANDLOCK", "bogus")
	if _, err := LoadConfig(cfgPath); err == nil {
		t.Fatal("expected error for invalid KARON_LANDLOCK value")
	}

	// 5. Invalid YAML mode fails validation.
	t.Setenv("KARON_LANDLOCK", "")
	badYAMLPath := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(badYAMLPath, []byte("landlock:\n  mode: invalid-mode\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(badYAMLPath); err == nil {
		t.Fatal("expected error for invalid YAML landlock.mode")
	}
}

func TestBuildLandlockPlanDefaultsAndSafeEtc(t *testing.T) {
	t.Setenv("KARON_HOST_ETC", "")
	cfg := DefaultConfig()
	plan, err := BuildLandlockPlan(cfg, LandlockOptions{})
	if err != nil {
		t.Fatalf("BuildLandlockPlan: %v", err)
	}
	if plan.Mode != LandlockModeAuto {
		t.Fatalf("plan.Mode = %q, want auto", plan.Mode)
	}
	if len(plan.ReadWriteDirs) != 0 {
		t.Fatalf("expected ZERO write paths by default, got %v", plan.ReadWriteDirs)
	}

	requiredRO := []string{
		"/proc", "/sys", "/usr", "/lib", "/lib64", "/bin", "/sbin",
		"/opt", "/srv", "/var/www", "/app",
		"/var/lib/dpkg", "/var/lib/rpm", "/var/lib/apk", "/var/lib/karon",
		"/run/secrets/kubernetes.io",
		"/etc/os-release", "/etc/redhat-release", "/etc/debian_version", "/etc/alpine-release",
		"/etc/ssl", "/etc/pki", "/etc/ca-certificates",
		"/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/passwd",
		"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d",
		"/etc/swanctl/swanctl.conf", "/etc/swanctl/conf.d",
		"/etc/ipsec.conf",
		"/etc/systemd", "/etc/nginx", "/etc/apache2", "/etc/httpd", "/etc/haproxy", "/etc/karon",
	}
	for _, want := range requiredRO {
		if !slices.Contains(plan.ReadOnlyPaths, want) {
			t.Errorf("missing required read-only path %q in plan", want)
		}
	}

	forbidden := []string{
		"/", "/etc", "/home", "/root",
		"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d",
		"/etc/ssh", "/etc/swanctl", "/etc/ipsec.d", "/etc/ipsec.secrets",
		"/etc/swanctl/private", "/etc/swanctl/rsa", "/etc/swanctl/ecdsa",
		"/etc/swanctl/pkcs8", "/etc/swanctl/pkcs12", "/etc/ipsec.d/private",
	}
	for _, bad := range forbidden {
		if slices.Contains(plan.ReadOnlyPaths, bad) {
			t.Errorf("forbidden path %q must NEVER appear in default ReadOnlyPaths", bad)
		}
		if slices.Contains(plan.ReadWriteDirs, bad) {
			t.Errorf("forbidden path %q must NEVER appear in ReadWriteDirs", bad)
		}
	}
}

func TestBuildLandlockPlanRejectsSensitivePathsEvenInAllowRead(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Landlock.AllowRead = []string{
		"/",
		"/etc",
		"/etc/nginx/..",
		"/home",
		"/root",
		"/etc/shadow",
		"/etc/gshadow",
		"/etc/sudoers",
		"/etc/sudoers.d",
		"/etc/sudoers.d/admin",
		"/home/alice/.ssh",
		"/home/alice/.ssh/id_rsa",
		"/home/alice/.aws/credentials",
		"/home/alice/.kube/config",
		"/home/alice/.gnupg",
		"/app/.env",
		"/app/.env.production",
		"/etc/ipsec.secrets",
		"/etc/swanctl/swanctl.secrets",
		"/etc/swanctl",
		"/etc/swanctl/private",
		"/etc/swanctl/private/key.pem",
		"/etc/swanctl/rsa/host.pem",
		"/etc/swanctl/ecdsa/host.pem",
		"/etc/swanctl/pkcs8/host.pem",
		"/etc/swanctl/pkcs12/host.p12",
		"/etc/ipsec.d",
		"/host/etc/ipsec.d",
		"/etc/ipsec.d/private",
		"/etc/ipsec.d/private/host.key",
		"/etc/ipsec.d/ipsec.secrets",
		"/etc/ipsec.d/vpn.conf",
		"/etc/ssh/ssh_host_rsa_key",
		"/etc/ssh/ssh_host_dsa_key",
		"/home/runner/work/karon/karon/testenv",
	}

	plan, err := BuildLandlockPlan(cfg, LandlockOptions{})
	if err != nil {
		t.Fatalf("BuildLandlockPlan: %v", err)
	}

	// Scoped CI workspace inside /home and individual ipsec.d/*.conf files ARE permitted.
	for _, want := range []string{"/home/runner/work/karon/karon/testenv", "/etc/ipsec.d/vpn.conf"} {
		if !slices.Contains(plan.ReadOnlyPaths, want) {
			t.Fatalf("expected %q to be allowed in ReadOnlyPaths", want)
		}
	}

	mustReject := []string{
		"/", "/etc", "/home", "/root",
		"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d", "/etc/sudoers.d/admin",
		"/home/alice/.ssh", "/home/alice/.ssh/id_rsa",
		"/home/alice/.aws/credentials", "/home/alice/.kube/config", "/home/alice/.gnupg",
		"/app/.env", "/app/.env.production",
		"/etc/ipsec.secrets", "/etc/swanctl/swanctl.secrets", "/etc/swanctl",
		"/etc/swanctl/private", "/etc/swanctl/private/key.pem",
		"/etc/swanctl/rsa/host.pem", "/etc/swanctl/ecdsa/host.pem",
		"/etc/swanctl/pkcs8/host.pem", "/etc/swanctl/pkcs12/host.p12",
		"/etc/ipsec.d", "/host/etc/ipsec.d",
		"/etc/ipsec.d/private", "/etc/ipsec.d/private/host.key", "/etc/ipsec.d/ipsec.secrets",
		"/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_dsa_key",
	}
	for _, bad := range mustReject {
		if slices.Contains(plan.ReadOnlyPaths, bad) {
			t.Errorf("sensitive path %q leaked into ReadOnlyPaths", bad)
		}
		if !slices.Contains(plan.RejectedPaths, bad) {
			t.Errorf("expected sensitive path %q to be recorded in RejectedPaths (got %v)", bad, plan.RejectedPaths)
		}
	}
}

func TestBuildLandlockPlanHostEtcDynamicInputsAndWriteDirs(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SpoolDir = "/var/spool/karon"
	cfg.TLS = TLSConfig{
		CACert:     "/etc/custom-pki/ca.crt",
		ClientCert: "/etc/custom-pki/client.crt",
		ClientKey:  "/etc/custom-pki/client.key",
	}
	cfg.AppMappings = []AppMapping{
		{PathPrefix: "/srv/payments", AppName: "payments"},
	}

	plan, err := BuildLandlockPlan(cfg, LandlockOptions{
		ConfigPath: "/etc/karon/agent.yaml",
		EnrollDir:  "/var/lib/karon/pki",
		ScanImage:  "dir:/tmp/some-app",
		HostEtcDir: "/host/etc",
	})
	if err != nil {
		t.Fatalf("BuildLandlockPlan: %v", err)
	}

	// Host /etc applies explicit safe subpaths only, never blanket /host/etc or /host/etc/shadow.
	for _, want := range []string{
		"/host/etc/os-release",
		"/host/etc/ssl",
		"/host/etc/nginx",
		"/host/etc/ssh/sshd_config",
		"/host/var/lib/dpkg",
		"/host/lib/apk",
		"/etc/karon/agent.yaml",
		"/etc/custom-pki/ca.crt",
		"/etc/custom-pki/client.crt",
		"/etc/custom-pki/client.key",
		"/srv/payments",
		"/tmp/some-app",
	} {
		if !slices.Contains(plan.ReadOnlyPaths, want) {
			t.Errorf("expected %q in ReadOnlyPaths", want)
		}
	}
	for _, bad := range []string{"/host/etc", "/host/etc/shadow", "/host/etc/gshadow", "/host/etc/sudoers"} {
		if slices.Contains(plan.ReadOnlyPaths, bad) {
			t.Errorf("forbidden host path %q leaked into ReadOnlyPaths", bad)
		}
	}

	wantRW := []string{"/var/spool/karon", "/var/lib/karon/pki"}
	if !slices.Equal(plan.ReadWriteDirs, wantRW) {
		t.Fatalf("ReadWriteDirs = %v, want %v", plan.ReadWriteDirs, wantRW)
	}
}

func TestBuildLandlockPlanSSHHostPubKeyGlobAndIPsecSafeSubpaths(t *testing.T) {
	base := t.TempDir()
	hostEtc := filepath.Join(base, "etc")
	sshDir := filepath.Join(hostEtc, "ssh")
	ipsecDir := filepath.Join(hostEtc, "ipsec.d")
	ipsecPrivDir := filepath.Join(ipsecDir, "private")
	ipsecSubConfDir := filepath.Join(ipsecDir, "subdir.conf")
	for _, d := range []string{sshDir, ipsecPrivDir, ipsecSubConfDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	pubDSA := filepath.Join(sshDir, "ssh_host_dsa_key.pub")
	pubRSA := filepath.Join(sshDir, "ssh_host_rsa_key.pub")
	privDSA := filepath.Join(sshDir, "ssh_host_dsa_key")
	vpnConf := filepath.Join(ipsecDir, "vpn.conf")
	privKey := filepath.Join(ipsecPrivDir, "key.pem")
	ipsecSecrets := filepath.Join(ipsecDir, "ipsec.secrets")
	envConf := filepath.Join(ipsecDir, ".env.conf")
	nestedConf := filepath.Join(ipsecSubConfDir, "nested.conf")
	outsideConf := filepath.Join(base, "outside.conf")
	for path, body := range map[string]string{
		pubDSA:       "ssh-dss AAAA test\n",
		pubRSA:       "ssh-rsa AAAA test\n",
		privDSA:      "PRIVATE KEY\n",
		vpnConf:      "conn site\n  ike=aes256-sha256-dh22\n",
		privKey:      "PRIVATE IPSEC KEY\n",
		ipsecSecrets: ": PSK \"secret\"\n",
		envConf:      "SECRET=1\n",
		nestedConf:   "conn nested\n",
		outsideConf:  "conn outside\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	evilSym := filepath.Join(sshDir, "ssh_host_evil_key.pub")
	evilIPsecSecretSym := filepath.Join(ipsecDir, "evil-secret.conf")
	evilIPsecOutsideSym := filepath.Join(ipsecDir, "evil-outside.conf")
	if runtime.GOOS != "windows" {
		for link, target := range map[string]string{
			evilSym:             privDSA,
			evilIPsecSecretSym:  privKey,
			evilIPsecOutsideSym: outsideConf,
		} {
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
		}
	}

	plan, err := BuildLandlockPlan(DefaultConfig(), LandlockOptions{HostEtcDir: hostEtc})
	if err != nil {
		t.Fatalf("BuildLandlockPlan: %v", err)
	}

	for _, want := range []string{
		normalizeGuardPath(pubDSA),
		normalizeGuardPath(pubRSA),
		normalizeGuardPath(filepath.Join(hostEtc, "swanctl", "swanctl.conf")),
		normalizeGuardPath(filepath.Join(hostEtc, "swanctl", "conf.d")),
		normalizeGuardPath(filepath.Join(hostEtc, "ipsec.conf")),
		normalizeGuardPath(vpnConf),
	} {
		if !slices.Contains(plan.ReadOnlyPaths, want) {
			t.Errorf("expected %q in ReadOnlyPaths (got %v)", want, plan.ReadOnlyPaths)
		}
	}

	forbidClean := []string{
		normalizeGuardPath(sshDir),
		normalizeGuardPath(privDSA),
		normalizeGuardPath(filepath.Join(hostEtc, "swanctl")),
		normalizeGuardPath(filepath.Join(hostEtc, "swanctl", "private")),
		normalizeGuardPath(filepath.Join(hostEtc, "ipsec.secrets")),
		normalizeGuardPath(ipsecDir),
		normalizeGuardPath(ipsecPrivDir),
		normalizeGuardPath(privKey),
		normalizeGuardPath(ipsecSecrets),
		normalizeGuardPath(envConf),
		normalizeGuardPath(ipsecSubConfDir),
		normalizeGuardPath(nestedConf),
	}
	if runtime.GOOS != "windows" {
		forbidClean = append(forbidClean,
			normalizeGuardPath(evilSym),
			normalizeGuardPath(evilIPsecSecretSym),
			normalizeGuardPath(evilIPsecOutsideSym),
		)
	}
	for _, bad := range forbidClean {
		if slices.Contains(plan.ReadOnlyPaths, bad) {
			t.Errorf("forbidden path %q leaked into ReadOnlyPaths", bad)
		}
	}

	for _, p := range []string{"/etc/ipsec.d", normalizeGuardPath(ipsecDir), normalizeGuardPath(ipsecPrivDir), normalizeGuardPath(privKey), normalizeGuardPath(ipsecSecrets)} {
		if !isLandlockPathDenied(p) {
			t.Errorf("isLandlockPathDenied(%q) = false, want true", p)
		}
	}
	for _, p := range []string{"/etc/ipsec.d/vpn.conf", normalizeGuardPath(vpnConf)} {
		if isLandlockPathDenied(p) {
			t.Errorf("isLandlockPathDenied(%q) = true, want false", p)
		}
	}
}

func TestPrepareLandlockWriteDirs(t *testing.T) {
	base := t.TempDir()
	spool := filepath.Join(base, "spool")
	enroll := filepath.Join(base, "pki")

	if err := PrepareLandlockWriteDirs(spool, enroll); err != nil {
		t.Fatalf("PrepareLandlockWriteDirs: %v", err)
	}
	for _, dir := range []string{spool, enroll} {
		st, err := os.Stat(dir)
		if err != nil || !st.IsDir() {
			t.Fatalf("expected dir %q to exist: err=%v", dir, err)
		}
		if runtime.GOOS != "windows" && st.Mode().Perm() != 0o700 {
			t.Fatalf("dir %q perm = %o, want 0700", dir, st.Mode().Perm())
		}
	}

	// Refuses denied sensitive paths and relative traversal paths.
	if err := PrepareLandlockWriteDirs("/etc/shadow", ""); err == nil {
		t.Fatal("expected error when preparing denied path")
	}
	if err := PrepareLandlockWriteDirs("../spool", ""); err == nil {
		t.Fatal("expected error when preparing relative path")
	}
}

func TestIsAbsolutePlanPathCrossPlatform(t *testing.T) {
	cases := []struct {
		raw     string
		linux   bool
		darwin  bool
		windows bool
	}{
		{"/etc/haproxy", true, true, true},
		{"/tmp/some-app", true, true, true},
		{"/", true, true, true},
		{`C:\Users\runner\AppData\Local\Temp\spool`, false, false, true},
		{"c:/var/spool/karon", false, false, true},
		{`C:\`, false, false, false},
		{"C:/", false, false, false},
		{"C:", false, false, false},
		{"C:relative", false, false, false},
		{"1:/not-a-drive", false, false, false},
		{"..", false, false, false},
		{"../etc/shadow", false, false, false},
		{"./etc/shadow", false, false, false},
		{"shadow", false, false, false},
		{"etc/ssl", false, false, false},
		{"", false, false, false},
	}
	for _, tc := range cases {
		cleaned := normalizeGuardPath(tc.raw)
		if got := isAbsolutePlanPathForOS(cleaned, "linux"); got != tc.linux {
			t.Errorf("isAbsolutePlanPathForOS(%q [cleaned=%q], linux) = %v, want %v", tc.raw, cleaned, got, tc.linux)
		}
		if got := isAbsolutePlanPathForOS(cleaned, "darwin"); got != tc.darwin {
			t.Errorf("isAbsolutePlanPathForOS(%q [cleaned=%q], darwin) = %v, want %v", tc.raw, cleaned, got, tc.darwin)
		}
		if got := isAbsolutePlanPathForOS(cleaned, "windows"); got != tc.windows {
			t.Errorf("isAbsolutePlanPathForOS(%q [cleaned=%q], windows) = %v, want %v", tc.raw, cleaned, got, tc.windows)
		}
	}
}

func TestIsSensitivePathBlockedExhaustive(t *testing.T) {
	blocked := []string{
		".env",
		".ENV",
		".env.local",
		".env.production",
		".env.staging",
		".env.example",
		"/app/.env",
		"/app/.env.local",
		`C:\app\.env.production`,
		"/home/u/.ssh/id_rsa",
		"/home/u/.ssh/id_ed25519",
		"/home/u/.ssh/id_ecdsa",
		"/home/u/.ssh/id_dsa",
		"/home/u/.ssh/config",
		"/home/u/.ssh",
		`C:\Users\alice\.ssh\id_rsa`,
		`C:\Users\alice\.ssh\id_ed25519`,
		"/home/u/.aws/credentials",
		`C:\Users\alice\.aws\credentials`,
		"/home/u/.kube/config",
		`C:\Users\alice\.kube\config`,
		"/root/.gnupg/secring.gpg",
		"/home/u/.gnupg",
		"/etc/shadow",
		"/etc/shadow-",
		"/etc/gshadow",
		"/etc/sudoers",
		"/etc/sudoers.d",
		"/etc/sudoers.d/wheel",
		"/host/etc/shadow",
		"/app/sub/../../etc/shadow",
		"/etc/ipsec.secrets",
		"/host/etc/ipsec.secrets",
		"/etc/swanctl/swanctl.secrets",
		"/etc/swanctl/custom.secrets",
		"/etc/swanctl/private",
		"/etc/swanctl/private/key.pem",
		"/etc/swanctl/rsa/host.pem",
		"/etc/swanctl/ecdsa/host.pem",
		"/etc/swanctl/pkcs8/host.pem",
		"/etc/swanctl/pkcs12/host.p12",
		"/host/etc/swanctl/private/host.pem",
		"/etc/ipsec.d/private",
		"/etc/ipsec.d/private/host.key",
		"/etc/ssh/ssh_host_rsa_key",
		"/etc/ssh/ssh_host_dsa_key",
		"/etc/ssh/ssh_host_ecdsa_key",
		"/etc/ssh/ssh_host_ed25519_key",
		`C:\etc\ipsec.secrets`,
		`C:\etc\swanctl\private\key.pem`,
	}
	for _, p := range blocked {
		if !IsSensitivePathBlocked(p) {
			t.Errorf("IsSensitivePathBlocked(%q) = false, want true", p)
		}
	}

	allowed := []string{
		"",
		"/",
		"package.json",
		"/app/package.json",
		"/app/go.mod",
		"/app/requirements.txt",
		"/app/pom.xml",
		"/app/pyproject.toml",
		"/etc/nginx/nginx.conf",
		"/etc/ssh/sshd_config",
		"/etc/ssh/sshd_config.d/50-hardening.conf",
		"/etc/ssh/ssh_host_dsa_key.pub",
		"/etc/ssh/ssh_host_rsa_key.pub",
		"/etc/ssh/ssh_host_ed25519_key.pub",
		"/etc/swanctl/swanctl.conf",
		"/etc/swanctl/conf.d/site.conf",
		"/etc/ipsec.conf",
		"/etc/ipsec.d/site.conf",
		"/app/src/env.js",
		"/app/src/dotenv.ts",
		`C:\inetpub\wwwroot\web.config`,
		"/var/www/html/index.html",
	}
	for _, p := range allowed {
		if IsSensitivePathBlocked(p) {
			t.Errorf("IsSensitivePathBlocked(%q) = true, want false", p)
		}
	}
}

func TestReadersSkipBlockedSensitiveFilesAndSymlinks(t *testing.T) {
	dir := t.TempDir()
	envFile := filepath.Join(dir, ".env")
	if err := os.WriteFile(envFile, []byte("SECRET_TOKEN=supersecret\nflask==3.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sshKey := filepath.Join(dir, "id_rsa")
	if err := os.WriteFile(sshKey, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	normalFile := filepath.Join(dir, "requirements.txt")
	if err := os.WriteFile(normalFile, []byte("flask==3.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, target := range []string{envFile, sshKey} {
		if _, err := readFileCapped(target, 1024); !errors.Is(err, ErrSensitivePathBlocked) {
			t.Errorf("readFileCapped(%q) err = %v, want ErrSensitivePathBlocked", target, err)
		}
		if _, err := readFilePrefix(target, 1024); !errors.Is(err, ErrSensitivePathBlocked) {
			t.Errorf("readFilePrefix(%q) err = %v, want ErrSensitivePathBlocked", target, err)
		}
		if _, err := readStaticSourceCapped(target, 1024); !errors.Is(err, ErrSensitivePathBlocked) {
			t.Errorf("readStaticSourceCapped(%q) err = %v, want ErrSensitivePathBlocked", target, err)
		}
		if _, err := readHeadCapped(target, 1024); !errors.Is(err, ErrSensitivePathBlocked) {
			t.Errorf("readHeadCapped(%q) err = %v, want ErrSensitivePathBlocked", target, err)
		}
		if _, err := readDeepHardeningFile(target, 1024); !errors.Is(err, ErrSensitivePathBlocked) {
			t.Errorf("readDeepHardeningFile(%q) err = %v, want ErrSensitivePathBlocked", target, err)
		}
	}

	if comps := extractRequirementsTxt(envFile, dir); len(comps) != 0 {
		t.Fatalf("extractRequirementsTxt(.env) returned %d comps, want 0", len(comps))
	}
	if comps := extractRequirementsTxt(normalFile, dir); len(comps) != 1 {
		t.Fatalf("extractRequirementsTxt(requirements.txt) returned %d comps, want 1", len(comps))
	}

	// Symlink escape pointing to .env must also be blocked.
	if runtime.GOOS != "windows" {
		symPath := filepath.Join(dir, "innocent.txt")
		if err := os.Symlink(envFile, symPath); err != nil {
			t.Fatal(err)
		}
		if _, err := readFileCapped(symPath, 1024); !errors.Is(err, ErrSensitivePathBlocked) {
			t.Fatalf("readFileCapped(symlink->.env) err = %v, want ErrSensitivePathBlocked", err)
		}
	}
}

func TestApplyLandlockOffAndNonLinuxBehavior(t *testing.T) {
	// 1. mode=off always skips cleanly on all platforms without restricting the test process.
	cfgOff := DefaultConfig()
	cfgOff.Landlock.Mode = LandlockModeOff
	res, err := ApplyLandlock(cfgOff, LandlockOptions{})
	if err != nil {
		t.Fatalf("ApplyLandlock(off): %v", err)
	}
	if !res.Skipped || res.Active || res.Mode != LandlockModeOff {
		t.Fatalf("unexpected off result: %+v", res)
	}

	// 2. Invalid mode always fails.
	cfgBad := DefaultConfig()
	cfgBad.Landlock.Mode = "invalid"
	if _, err := ApplyLandlock(cfgBad, LandlockOptions{}); err == nil {
		t.Fatal("expected error for invalid mode")
	}

	// 3. Non-Linux behavior: auto is a clean no-op, strict fails closed with ErrLandlockUnsupported.
	if runtime.GOOS != "linux" {
		cfgAuto := DefaultConfig()
		cfgAuto.Landlock.Mode = LandlockModeAuto
		resAuto, err := ApplyLandlock(cfgAuto, LandlockOptions{})
		if err != nil {
			t.Fatalf("non-Linux ApplyLandlock(auto) err = %v, want nil", err)
		}
		if resAuto.Active || !resAuto.Degraded {
			t.Fatalf("unexpected non-Linux auto result: %+v", resAuto)
		}

		cfgStrict := DefaultConfig()
		cfgStrict.Landlock.Mode = LandlockModeStrict
		if _, err := ApplyLandlock(cfgStrict, LandlockOptions{}); !errors.Is(err, ErrLandlockUnsupported) {
			t.Fatalf("non-Linux ApplyLandlock(strict) err = %v, want ErrLandlockUnsupported", err)
		}
	}
}

// TestApplyLandlockLinuxSubprocess verifies real Linux kernel Landlock MAC enforcement
// inside an isolated child process so the parent `go test` runner is never restricted.
// When the parent test binary is CGO-enabled (e.g. `go test -race` or default Linux CGO=1),
// it also verifies graceful CGO degradation in auto/strict modes AND compiles a static
// CGO_ENABLED=0 child test binary so real kernel EACCES enforcement is always exercised.
func TestApplyLandlockLinuxSubprocess(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only Landlock kernel enforcement test")
	}

	// If running under CGO=1 (where Go's syscall.AllThreadsSyscall returns EOPNOTSUPP),
	// verify auto degrades cleanly and strict fails closed with ErrLandlockUnsupported.
	if isCGOTestBinary() {
		cfgAuto := DefaultConfig()
		cfgAuto.Landlock.Mode = LandlockModeAuto
		resAuto, err := ApplyLandlock(cfgAuto, LandlockOptions{})
		if err != nil {
			t.Fatalf("CGO ApplyLandlock(auto) err = %v, want graceful degrade", err)
		}
		if resAuto.Active || !resAuto.Degraded {
			t.Fatalf("CGO ApplyLandlock(auto) = %+v, want Degraded=true Active=false", resAuto)
		}

		cfgStrict := DefaultConfig()
		cfgStrict.Landlock.Mode = LandlockModeStrict
		if _, err := ApplyLandlock(cfgStrict, LandlockOptions{}); !errors.Is(err, ErrLandlockUnsupported) {
			t.Fatalf("CGO ApplyLandlock(strict) err = %v, want ErrLandlockUnsupported", err)
		}
	}

	base := t.TempDir()
	allowRO := filepath.Join(base, "allowed-ro")
	outside := filepath.Join(base, "outside-denied")
	awsDir := filepath.Join(base, ".aws")
	spool := filepath.Join(base, "spool-rw")
	hostEtc := filepath.Join(base, "etc")
	ipsecPriv := filepath.Join(hostEtc, "ipsec.d", "private")
	for _, d := range []string{allowRO, outside, awsDir, spool, ipsecPriv} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(allowRO, "ok.txt"), []byte("readable"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("blocked"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(awsDir, "credentials"), []byte("aws_secret_access_key=LEAKED\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostEtc, "ipsec.d", "vpn.conf"), []byte("conn test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ipsecPriv, "key.pem"), []byte("PRIVATE KEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	testBin := os.Args[0]
	if isCGOTestBinary() {
		staticBin := filepath.Join(base, "agent-static.test")
		buildCmd := exec.Command("go", "test", "-c", "-o", staticBin, ".")
		buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("failed to compile static CGO_ENABLED=0 test binary: %v\nOutput:\n%s", err, string(out))
		}
		testBin = staticBin
	}

	cmd := exec.Command(testBin, "-test.run=^TestApplyLandlockLinuxSubprocessHelper$")
	cmd.Env = append(os.Environ(),
		"KARON_LL_SUBPROC=1",
		"KARON_LL_ALLOW_RO="+allowRO,
		"KARON_LL_OUTSIDE="+outside,
		"KARON_LL_AWS_DIR="+awsDir,
		"KARON_LL_SPOOL="+spool,
		"KARON_LL_HOST_ETC="+hostEtc,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "SKIP_NO_KERNEL_LANDLOCK") {
			t.Skipf("kernel does not have Landlock enabled: %s", strings.TrimSpace(string(out)))
		}
		t.Fatalf("Landlock subprocess failed: %v\nOutput:\n%s", err, string(out))
	}
}

func isCGOTestBinary() bool {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, s := range bi.Settings {
		if s.Key == "CGO_ENABLED" && s.Value == "1" {
			return true
		}
		if s.Key == "-race" && s.Value == "true" {
			return true
		}
	}
	return false
}

func TestApplyLandlockLinuxSubprocessHelper(t *testing.T) {
	if os.Getenv("KARON_LL_SUBPROC") != "1" {
		return
	}
	if runtime.GOOS != "linux" {
		return
	}
	allowRO := os.Getenv("KARON_LL_ALLOW_RO")
	outside := os.Getenv("KARON_LL_OUTSIDE")
	awsDir := os.Getenv("KARON_LL_AWS_DIR")
	spool := os.Getenv("KARON_LL_SPOOL")
	hostEtc := os.Getenv("KARON_LL_HOST_ETC")

	cfg := DefaultConfig()
	cfg.SpoolDir = spool
	cfg.Landlock = LandlockConfig{
		Mode: LandlockModeStrict,
		// Include adversarial relative path and sensitive parent dirs (.aws, /etc/ssh, ipsec.d)
		// to verify kernel enforcement still blocks them even when requested in allow_read.
		AllowRead: []string{allowRO, "..", awsDir, "/etc/ssh", filepath.Join(hostEtc, "ipsec.d")},
	}

	res, err := ApplyLandlock(cfg, LandlockOptions{HostEtcDir: hostEtc})
	if err != nil {
		if errors.Is(err, ErrLandlockUnsupported) {
			t.Log("SKIP_NO_KERNEL_LANDLOCK")
			t.FailNow()
		}
		t.Fatalf("ApplyLandlock(strict) failed: %v", err)
	}
	if !res.Active || res.ABIVersion < 1 || res.WriteRules != 1 {
		t.Fatalf("unexpected active Landlock result: %+v", res)
	}

	// 1. Reading inside allowlisted RO dir must succeed.
	data, err := os.ReadFile(filepath.Join(allowRO, "ok.txt"))
	if err != nil || string(data) != "readable" {
		t.Fatalf("expected RO read to succeed, got data=%q err=%v", string(data), err)
	}

	// 2. Writing inside allowlisted RO dir must fail with EACCES.
	if err := os.WriteFile(filepath.Join(allowRO, "mutate.txt"), []byte("nope"), 0o600); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("expected EACCES writing inside RO dir, got %v", err)
	}

	// 3. Reading outside allowlist and inside rejected .aws parent dir must fail with EACCES.
	if _, err := os.ReadFile(filepath.Join(outside, "secret.txt")); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("expected EACCES reading outside allowlist, got %v", err)
	}
	if awsDir != "" {
		if _, err := os.ReadFile(filepath.Join(awsDir, "credentials")); !errors.Is(err, syscall.EACCES) {
			t.Fatalf("expected EACCES reading .aws/credentials even when .aws was requested, got %v", err)
		}
	}
	if hostEtc != "" {
		if got, err := os.ReadFile(filepath.Join(hostEtc, "ipsec.d", "vpn.conf")); err != nil || string(got) != "conn test\n" {
			t.Fatalf("expected globbed ipsec.d/vpn.conf read to succeed, got %q err=%v", string(got), err)
		}
		if _, err := os.ReadFile(filepath.Join(hostEtc, "ipsec.d", "private", "key.pem")); !errors.Is(err, syscall.EACCES) {
			t.Fatalf("expected EACCES reading ipsec.d/private/key.pem even when ipsec.d was requested, got %v", err)
		}
	}

	// 4. Writing, reading, and deleting inside configured spool_dir must succeed.
	spoolFile := filepath.Join(spool, "snap-1.json.gz")
	if err := os.WriteFile(spoolFile, []byte("ok-spool"), 0o600); err != nil {
		t.Fatalf("expected write inside spool_dir to succeed, got %v", err)
	}
	if got, err := os.ReadFile(spoolFile); err != nil || string(got) != "ok-spool" {
		t.Fatalf("expected read inside spool_dir to succeed, got %q err=%v", string(got), err)
	}
	if err := os.Remove(spoolFile); err != nil {
		t.Fatalf("expected remove inside spool_dir to succeed, got %v", err)
	}

	// 5. Verify PR_SET_NO_NEW_PRIVS is active on the process.
	statusBytes, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatalf("read /proc/self/status: %v", err)
	}
	if !strings.Contains(string(statusBytes), "NoNewPrivs:\t1") {
		t.Fatalf("expected NoNewPrivs: 1 in /proc/self/status")
	}
}

func BenchmarkIsSensitivePathBlocked(b *testing.B) {
	paths := []string{
		"/srv/orders/package.json",
		"/app/.env.production",
		"/home/alice/.ssh/id_ed25519",
		"/etc/nginx/nginx.conf",
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = IsSensitivePathBlocked(paths[i%len(paths)])
	}
}

func BenchmarkBuildLandlockPlan(b *testing.B) {
	cfg := DefaultConfig()
	cfg.SpoolDir = "/var/spool/karon"
	opts := LandlockOptions{EnrollDir: "/var/lib/karon/pki", ScanImage: "dir:/tmp/app"}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := BuildLandlockPlan(cfg, opts); err != nil {
			b.Fatal(err)
		}
	}
}
