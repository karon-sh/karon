package agent

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/karon-sh/karon/internal/model"
)

func TestParseLinuxOSReleaseFixtures(t *testing.T) {
	// 1. KARON_HOST_ETC override with PRETTY_NAME, VERSION_ID, ID, comments & blank lines
	etcDir := t.TempDir()
	osRelPath := filepath.Join(etcDir, "os-release")
	content := `# comment line

NAME="Red Hat Enterprise Linux"
PRETTY_NAME="Red Hat Enterprise Linux 9.4 (Plow)"
VERSION_ID="9.4"
ID='rhel'
`
	if err := os.WriteFile(osRelPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KARON_HOST_ETC", etcDir)

	var info model.HostInfo
	parseLinuxOSRelease(&info)
	if info.OSName != "Red Hat Enterprise Linux 9.4 (Plow)" || info.OSVersion != "9.4" || info.OSDistro != "rhel" {
		t.Fatalf("parseLinuxOSRelease got %+v", info)
	}

	// 2. Fallback to NAME when PRETTY_NAME is absent
	nameOnlyPath := filepath.Join(t.TempDir(), "os-release")
	if err := os.WriteFile(nameOnlyPath, []byte("NAME=\"Alpine Linux\"\nVERSION_ID=3.20.1\nID=Alpine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var info2 model.HostInfo
	if !parseLinuxOSReleaseFile(nameOnlyPath, &info2) {
		t.Fatal("expected parseLinuxOSReleaseFile=true")
	}
	if info2.OSName != "Alpine Linux" || info2.OSVersion != "3.20.1" || info2.OSDistro != "alpine" {
		t.Fatalf("NAME fallback got %+v", info2)
	}

	// 3. Empty file returns false (allows fallback) & missing file returns false
	emptyPath := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(emptyPath, []byte("# only comments\n\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if parseLinuxOSReleaseFile(emptyPath, &model.HostInfo{}) {
		t.Fatal("expected empty os-release to return false")
	}
	if parseLinuxOSReleaseFile(filepath.Join(t.TempDir(), "missing"), &model.HostInfo{}) {
		t.Fatal("expected missing os-release to return false")
	}
}

func TestDetectPlatformWithEnvCrossPlatform(t *testing.T) {
	validCID := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cgroupFixture := "0::/kubepods.slice/cri-containerd-" + validCID + ".scope\n"

	makeEnv := func(goos, goarch string, envs map[string]string, files map[string]string, present map[string]bool, winBIOS string) platformProbeEnv {
		return platformProbeEnv{
			goos:   goos,
			goarch: goarch,
			getenv: func(k string) string { return envs[k] },
			readFile: func(p string) ([]byte, error) {
				if v, ok := files[p]; ok {
					return []byte(v), nil
				}
				return nil, os.ErrNotExist
			},
			fileExists:      func(p string) bool { return present[p] },
			readWindowsBIOS: func() string { return winBIOS },
		}
	}

	// 1. KARON_PLATFORM explicit override (docker populates container ID)
	t.Run("forced docker override", func(t *testing.T) {
		info := model.HostInfo{Hostname: "h1"}
		detectPlatformWithEnv(&info, makeEnv("linux", "amd64",
			map[string]string{"KARON_PLATFORM": "Docker"},
			map[string]string{"/proc/self/cgroup": cgroupFixture}, nil, ""))
		if info.Platform != "docker" || info.ContainerID != validCID[:12] {
			t.Fatalf("got platform=%q cid=%q", info.Platform, info.ContainerID)
		}
	})

	// 2. Kubernetes with serviceaccount namespace file & hostname pod fallback
	t.Run("kubernetes serviceaccount fallback", func(t *testing.T) {
		info := model.HostInfo{Hostname: "karon-ds-xyz"}
		detectPlatformWithEnv(&info, makeEnv("linux", "amd64",
			map[string]string{
				"KUBERNETES_SERVICE_HOST": "10.96.0.1",
				"NODE_NAME":               "node-01",
			},
			map[string]string{
				"/var/run/secrets/kubernetes.io/serviceaccount/namespace": "karon-system\n",
				"/proc/self/cgroup": cgroupFixture,
			}, nil, ""))
		if info.Platform != "kubernetes" || info.K8sPod != "karon-ds-xyz" || info.K8sNamespace != "karon-system" || info.K8sNode != "node-01" || info.ContainerID != validCID[:12] {
			t.Fatalf("unexpected k8s info: %+v", info)
		}
	})

	// 3. Docker via /.dockerenv & via cgroup alone
	t.Run("dockerenv", func(t *testing.T) {
		info := model.HostInfo{}
		detectPlatformWithEnv(&info, makeEnv("linux", "amd64", nil,
			map[string]string{"/proc/self/cgroup": cgroupFixture},
			map[string]bool{"/.dockerenv": true}, ""))
		if info.Platform != "docker" || info.ContainerID != validCID[:12] {
			t.Fatalf("dockerenv got %+v", info)
		}
	})
	t.Run("docker cgroup only", func(t *testing.T) {
		info := model.HostInfo{}
		detectPlatformWithEnv(&info, makeEnv("linux", "amd64", nil,
			map[string]string{"/proc/self/cgroup": cgroupFixture}, nil, ""))
		if info.Platform != "docker" || info.ContainerID != validCID[:12] {
			t.Fatalf("docker cgroup got %+v", info)
		}
	})

	// 4. macOS, AIX, IBM Power, IBM Z (z/VM, KVM, LPAR, missing sysinfo)
	for _, tc := range []struct {
		name    string
		goos    string
		goarch  string
		sysinfo string
		want    string
	}{
		{"darwin", "darwin", "arm64", "", "macos"},
		{"aix", "aix", "ppc64", "", "aix"},
		{"ibm-power ppc64le", "linux", "ppc64le", "", "ibm-power"},
		{"ibm-power ppc64", "linux", "ppc64", "", "ibm-power"},
		{"s390x z/VM", "linux", "s390x", "VM00 Control Program: z/VM    7.3.0\n", "ibm-zvm"},
		{"s390x KVM", "linux", "s390x", "VM00 Control Program: KVM/Linux\n", "ibm-z"},
		{"s390x LPAR", "linux", "s390x", "Manufacturer:         IBM\nLPAR Name:            PROD01\n", "ibm-z"},
		{"s390x fallback", "linux", "s390x", "", "ibm-z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{}
			if tc.sysinfo != "" {
				files["/proc/sysinfo"] = tc.sysinfo
			}
			info := model.HostInfo{}
			detectPlatformWithEnv(&info, makeEnv(tc.goos, tc.goarch, nil, files, nil, ""))
			if info.Platform != tc.want {
				t.Fatalf("got %q, want %q", info.Platform, tc.want)
			}
		})
	}

	// 5. Linux DMI sysfs virtualization/cloud classification
	for _, tc := range []struct {
		name   string
		vendor string
		prod   string
		want   string
	}{
		{"vmware", "VMware, Inc.", "VMware Virtual Platform", "vmware"},
		{"aws", "Amazon EC2", "c7g.xlarge", "aws"},
		{"gcp", "Google", "Google Compute Engine", "gcp"},
		{"azure msft virtual", "Microsoft Corporation", "Virtual Machine", "azure"},
		{"azure hyper-v", "Hyper-V", "", "azure"},
		{"kvm", "QEMU", "Standard PC (Q35)", "vm"},
		{"bare-metal", "Dell Inc.", "PowerEdge R750", "bare-metal"},
	} {
		t.Run("dmi_"+tc.name, func(t *testing.T) {
			info := model.HostInfo{}
			detectPlatformWithEnv(&info, makeEnv("linux", "amd64", nil,
				map[string]string{
					"/sys/class/dmi/id/sys_vendor":   tc.vendor,
					"/sys/class/dmi/id/product_name": tc.prod,
				}, nil, ""))
			if info.Platform != tc.want {
				t.Fatalf("DMI %s got %q, want %q", tc.name, info.Platform, tc.want)
			}
		})
	}

	// 6. Windows BIOS classification
	t.Run("windows bios azure", func(t *testing.T) {
		info := model.HostInfo{}
		detectPlatformWithEnv(&info, makeEnv("windows", "amd64", nil, nil, nil, "SystemManufacturer REG_SZ Microsoft Corporation\nSystemProductName REG_SZ Virtual Machine"))
		if info.Platform != "azure" {
			t.Fatalf("windows BIOS got %q, want azure", info.Platform)
		}
	})
}

func TestNormalizeContainerMachineID(t *testing.T) {
	// K8s node takes precedence & aligns hostname
	n := model.HostInfo{Platform: "kubernetes", Hostname: "pod-1", K8sNode: "node-a", K8sPod: "pod-1", K8sNamespace: "prod", ContainerID: "abc123"}
	normalizeContainerMachineID(&n)
	if n.MachineID != "k8s-node/node-a" || n.Hostname != "node-a" {
		t.Fatalf("k8s node normalization got %+v", n)
	}

	// K8s pod when NODE_NAME unset
	p := model.HostInfo{Platform: "kubernetes", Hostname: "pod-1", K8sPod: "pod-1", K8sNamespace: "prod"}
	normalizeContainerMachineID(&p)
	if p.MachineID != "prod/pod-1" {
		t.Fatalf("k8s pod normalization got %q", p.MachineID)
	}

	// Docker container ID
	d := model.HostInfo{Platform: "docker", Hostname: "c-host", ContainerID: "deadbeef1234"}
	normalizeContainerMachineID(&d)
	if d.MachineID != "deadbeef1234" {
		t.Fatalf("docker container ID got %q", d.MachineID)
	}

	// Docker fallback to hostname
	f := model.HostInfo{Platform: "docker", Hostname: "c-host"}
	normalizeContainerMachineID(&f)
	if f.MachineID != "c-host" {
		t.Fatalf("docker fallback got %q", f.MachineID)
	}

	// Bare-metal untouched
	bm := model.HostInfo{Platform: "bare-metal", Hostname: "srv1", MachineID: "uuid-1"}
	normalizeContainerMachineID(&bm)
	if bm.MachineID != "uuid-1" {
		t.Fatalf("bare-metal MachineID mutated: %q", bm.MachineID)
	}
}

func TestParseS390xSysinfoAndDefaultProbe(t *testing.T) {
	if got := parseS390xSysinfo("unrelated content"); got != "" {
		t.Fatalf("expected empty for unrelated sysinfo, got %q", got)
	}
	if got := parseS390xSysinfo("Manufacturer: IBM"); got != "ibm-z" {
		t.Fatalf("expected ibm-z, got %q", got)
	}
	env := defaultPlatformProbeEnv()
	if env.fileExists(filepath.Join(t.TempDir(), "no-such-file")) {
		t.Fatal("expected defaultPlatformProbeEnv.fileExists=false for missing file")
	}
	_ = errors.New
}
