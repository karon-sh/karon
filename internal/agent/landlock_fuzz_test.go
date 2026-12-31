package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// FuzzIsSensitivePathBlocked verifies that arbitrary or adversarial filesystem paths
// never panic and that mandatory secret/credential patterns are always blocked.
func FuzzIsSensitivePathBlocked(f *testing.F) {
	seeds := []string{
		"",
		"/",
		".",
		"..",
		"/etc/shadow",
		"/etc/SHADOW",
		"/etc/shadow-",
		"/etc/gshadow",
		"/etc/sudoers",
		"/etc/sudoers.d/99-admin",
		"/host/etc/shadow",
		"/srv/app/../../etc/shadow",
		`C:\etc\shadow`,
		"/app/.env",
		"/app/.env.production",
		"/app/.ENV.local",
		`C:\srv\app\.env.staging`,
		"/home/alice/.ssh/id_rsa",
		"/home/alice/.ssh/id_ed25519",
		"/home/alice/.ssh/authorized_keys",
		"/tmp/id_rsa",
		"/tmp/id_ed25519",
		"/home/alice/.aws/credentials",
		`C:\Users\alice\.aws\credentials`,
		"/home/alice/.kube/config",
		"/root/.gnupg/private-keys-v1.d/key",
		"/srv/app/package.json",
		"/srv/app/go.mod",
		"/srv/app/requirements.txt",
		"/etc/nginx/nginx.conf",
		"/etc/ssh/sshd_config",
		"/etc/ipsec.secrets",
		"/etc/swanctl/swanctl.secrets",
		"/etc/swanctl/private/key.pem",
		"/etc/ipsec.d/private/host.key",
		"/etc/ssh/ssh_host_dsa_key",
		"/etc/ssh/ssh_host_dsa_key.pub",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		// Must never panic on arbitrary input.
		_ = IsSensitivePathBlocked(raw)

		// Derive guaranteed-blocked paths from fuzz input to verify normalization
		// never accidentally unblocks mandatory secret targets.
		safeSeg := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				return r
			}
			return -1
		}, raw)
		if len(safeSeg) > 24 {
			safeSeg = safeSeg[:24]
		}
		if safeSeg == "" {
			safeSeg = "app"
		}

		mustBlock := []string{
			"/" + safeSeg + "/.env",
			"/" + safeSeg + "/.env." + safeSeg,
			"/" + safeSeg + "/.ssh/id_rsa",
			"/" + safeSeg + "/.ssh/id_ed25519",
			"/" + safeSeg + "/.aws/credentials",
			"/" + safeSeg + "/.kube/config",
			"/" + safeSeg + "/.gnupg/" + safeSeg,
			"/" + safeSeg + "/etc/shadow",
			"/" + safeSeg + "/etc/gshadow",
			"/" + safeSeg + "/etc/sudoers",
			"/" + safeSeg + "/etc/sudoers.d/" + safeSeg,
			"/" + safeSeg + "/etc/ipsec.secrets",
			"/" + safeSeg + "/etc/swanctl/" + safeSeg + ".secrets",
			"/" + safeSeg + "/etc/swanctl/private/" + safeSeg,
			"/" + safeSeg + "/etc/swanctl/rsa/" + safeSeg,
			"/" + safeSeg + "/etc/swanctl/ecdsa/" + safeSeg,
			"/" + safeSeg + "/etc/swanctl/pkcs8/" + safeSeg,
			"/" + safeSeg + "/etc/swanctl/pkcs12/" + safeSeg,
			"/" + safeSeg + "/etc/ipsec.d/private/" + safeSeg,
			"/" + safeSeg + "/etc/ssh/ssh_host_" + safeSeg + "_key",
		}
		for _, p := range mustBlock {
			if !IsSensitivePathBlocked(p) {
				t.Fatalf("IsSensitivePathBlocked(%q) = false, want true", p)
			}
		}

		mustAllow := []string{
			"/" + safeSeg + "/package.json",
			"/" + safeSeg + "/go.mod",
			"/" + safeSeg + "/requirements.txt",
			"/" + safeSeg + "/pom.xml",
			"/etc/nginx/nginx.conf",
			"/etc/ssh/sshd_config",
			"/etc/ssh/ssh_host_dsa_key.pub",
			"/etc/swanctl/swanctl.conf",
			"/etc/swanctl/conf.d/site.conf",
			"/etc/ipsec.conf",
			"/etc/ipsec.d/site.conf",
		}
		for _, p := range mustAllow {
			if IsSensitivePathBlocked(p) {
				t.Fatalf("IsSensitivePathBlocked(%q) = true, want false", p)
			}
		}
	})
}

// FuzzBuildLandlockPlan verifies that arbitrary config/flag inputs never panic,
// never allow forbidden roots or sensitive credential files into ReadOnlyPaths
// or ReadWriteDirs, and never grant write access when spool_dir and enroll_dir are unset.
func FuzzBuildLandlockPlan(f *testing.F) {
	f.Add("auto", "/etc/shadow,/home,/root,/app/.env,/srv/app", "", "", "", "")
	f.Add("strict", "/etc/nginx/..,/home/u/.ssh/id_rsa,/home/u/.aws/credentials", "/var/spool/karon", "/var/lib/karon/pki", "dir:/tmp/app", "/host/etc")
	f.Add("off", "/,/etc,/etc/gshadow,/etc/sudoers,/etc/sudoers.d/wheel", "/etc/shadow", "/root", "", "")
	f.Add("auto", "/home/runner/work/karon/karon/testenv, /opt/service", "", "", "", "/host/etc")
	f.Add("invalid", "/srv/app", "", "", "", "")

	forbiddenExact := map[string]bool{
		"/":              true,
		"/etc":           true,
		"/home":          true,
		"/root":          true,
		"/etc/shadow":    true,
		"/etc/gshadow":   true,
		"/etc/sudoers":   true,
		"/etc/sudoers.d": true,
	}

	f.Fuzz(func(t *testing.T, mode, allowCSV, spoolDir, enrollDir, scanImage, hostEtc string) {
		cfg := DefaultConfig()
		cfg.Landlock = LandlockConfig{
			Mode:      mode,
			AllowRead: ParseAllowReadCSV(allowCSV),
		}
		cfg.SpoolDir = spoolDir

		plan, err := BuildLandlockPlan(cfg, LandlockOptions{
			EnrollDir:  enrollDir,
			ScanImage:  scanImage,
			HostEtcDir: hostEtc,
		})
		if err != nil {
			// Only invalid mode should produce an error.
			if _, modeErr := NormalizeLandlockMode(mode); modeErr == nil {
				t.Fatalf("unexpected BuildLandlockPlan error for valid mode %q: %v", mode, err)
			}
			return
		}

		// Zero write paths when neither spool_dir nor enroll_dir is set.
		if strings.TrimSpace(spoolDir) == "" && strings.TrimSpace(enrollDir) == "" && len(plan.ReadWriteDirs) != 0 {
			t.Fatalf("expected zero ReadWriteDirs when spool_dir and enroll_dir are empty, got %v", plan.ReadWriteDirs)
		}

		checkPath := func(kind, p string) {
			if !isAbsolutePlanPath(p) {
				t.Fatalf("non-absolute path %q leaked into %s", p, kind)
			}
			low := strings.ToLower(p)
			if forbiddenExact[low] {
				t.Fatalf("forbidden path %q leaked into %s", p, kind)
			}
			if IsSensitivePathBlocked(p) {
				t.Fatalf("sensitive path %q leaked into %s", p, kind)
			}
		}

		for _, p := range plan.ReadOnlyPaths {
			checkPath("ReadOnlyPaths", p)
		}
		for _, p := range plan.ReadWriteDirs {
			checkPath("ReadWriteDirs", p)
		}
	})
}

// TestLandlockSecurityRegressionRelativeAndParentDirs is a QA security regression test
// covering relative path traversal and sensitive parent directory rules (.aws, .kube, /etc/ssh).
func TestLandlockSecurityRegressionRelativeAndParentDirs(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Landlock.AllowRead = []string{
		"..",
		"../..",
		"./etc/shadow",
		"shadow",
		"/home/alice/.aws",
		"/home/alice/.kube",
		"/etc/ssh",
	}
	plan, err := BuildLandlockPlan(cfg, LandlockOptions{})
	if err != nil {
		t.Fatalf("BuildLandlockPlan: %v", err)
	}
	for _, p := range plan.ReadOnlyPaths {
		if !isAbsolutePlanPath(p) {
			t.Errorf("SECURITY BUG: relative path %q entered ReadOnlyPaths (can traverse to /etc, /home, /root, or / depending on CWD)", p)
		}
		if runtime.GOOS == "linux" && !filepath.IsAbs(p) {
			t.Errorf("SECURITY BUG: non-POSIX path %q entered Linux ReadOnlyPaths", p)
		}
		low := strings.ToLower(p)
		if low == "/home/alice/.aws" || low == "/home/alice/.kube" || low == "/etc/ssh" {
			t.Errorf("SECURITY BUG: sensitive parent directory %q entered ReadOnlyPaths (Landlock directory rules recursively expose child credentials/keys)", p)
		}
	}
	for _, wantRejected := range []string{"..", "../..", "etc/shadow", "shadow", "/home/alice/.aws", "/home/alice/.kube", "/etc/ssh"} {
		if !slices.Contains(plan.RejectedPaths, wantRejected) {
			t.Errorf("expected %q to be recorded in RejectedPaths (got %v)", wantRejected, plan.RejectedPaths)
		}
	}
}

// TestOpenSafeReadOnlyRelativePathRegression verifies that openSafeReadOnly resolves
// relative paths against the current working directory before evaluating IsSensitivePathBlocked.
func TestOpenSafeReadOnlyRelativePathRegression(t *testing.T) {
	etcDir := filepath.Join(t.TempDir(), "etc")
	if err := os.MkdirAll(etcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	shadowPath := filepath.Join(etcDir, "shadow")
	if err := os.WriteFile(shadowPath, []byte("root:!:19000:0:99999:7:::\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Chdir(etcDir)
	f, err := openSafeReadOnly("shadow")
	if f != nil {
		_ = f.Close()
	}
	if err == nil {
		t.Fatalf("SECURITY BUG: openSafeReadOnly(\"shadow\") succeeded when CWD=%q (expected ErrSensitivePathBlocked)", etcDir)
	}
}

