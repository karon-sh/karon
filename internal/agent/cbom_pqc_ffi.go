package agent

import (
	"bufio"
	"debug/elf"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

const (
	pqcProviderLibOQS   = "liboqs"
	pqcAlgorithmsLibOQS = "ML-KEM,ML-DSA"
)

var pqcFFIExactPackages = map[string]bool{
	"liboqs-python":      true,
	"oqs":                true,
	"oqs-rs":             true,
	"oqs-sys":            true,
	"pqcrypto":           true,
	"pqcrypto-kyber":     true,
	"pqcrypto-dilithium": true,
	"pqcrypto-mlkem":     true,
	"pqcrypto-mldsa":     true,
}

// ParseProcMapsLibOQS scans Linux /proc/<pid>/maps text (strictly read-only) for loaded
// liboqs or OpenSSL OQS provider shared libraries (liboqs.so, liboqs.dylib, oqsprovider.so, oqs-provider).
func ParseProcMapsLibOQS(mapsText string) []string {
	var hits []string
	seen := make(map[string]bool)
	scanner := bufio.NewScanner(strings.NewReader(mapsText))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 6 {
			continue
		}
		mappedPath := strings.TrimSpace(strings.TrimSuffix(strings.Join(fields[5:], " "), " (deleted)"))
		if !isLibOQSLibraryPath(mappedPath) {
			continue
		}
		base := crossPlatformBase(mappedPath)
		low := strings.ToLower(base)
		if !seen[low] {
			seen[low] = true
			hits = append(hits, base)
		}
	}
	return hits
}

// InspectELFNeededLibOQS performs bounded, read-only ELF DT_NEEDED inspection on exePath
// using Go stdlib debug/elf to detect dynamic linkage to liboqs.so* or oqsprovider*.
func InspectELFNeededLibOQS(exePath string) []string {
	if strings.TrimSpace(exePath) == "" {
		return nil
	}
	f, err := os.Open(exePath)
	if err != nil {
		return nil
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil
	}
	ef, err := elf.NewFile(f)
	if err != nil {
		return nil
	}
	defer ef.Close()

	libs, err := ef.ImportedLibraries()
	if err != nil {
		return nil
	}
	var hits []string
	seen := make(map[string]bool)
	for _, lib := range libs {
		if !isLibOQSLibraryPath(lib) {
			continue
		}
		clean := crossPlatformBase(lib)
		low := strings.ToLower(clean)
		if !seen[low] {
			seen[low] = true
			hits = append(hits, clean)
		}
	}
	return hits
}

func isLibOQSLibraryPath(p string) bool {
	base := strings.ToLower(strings.TrimSpace(crossPlatformBase(p)))
	if base == "" {
		return false
	}
	return strings.HasPrefix(base, "liboqs.so") ||
		base == "liboqs.dylib" ||
		strings.HasPrefix(base, "liboqs.") && strings.HasSuffix(base, ".dylib") ||
		strings.HasPrefix(base, "oqsprovider.so") ||
		strings.Contains(base, "oqs-provider")
}

// ExtractPQCFFISBOMComponents inspects existing SBOM library components for Post-Quantum FFI
// wrapper packages (liboqs-python, oqs, oqs-rs, oqs-sys, pqcrypto*) and emits CycloneDX 1.6
// cryptographic-asset CBOM entries tagged with liboqs PQC metadata.
func ExtractPQCFFISBOMComponents(comps []model.CycloneDXComponent) []model.CycloneDXComponent {
	var out []model.CycloneDXComponent
	seen := make(map[string]bool)
	for _, c := range comps {
		if c.Type == "cryptographic-asset" || strings.TrimSpace(c.Name) == "" {
			continue
		}
		if !isPQCFFIWrapperPackage(c) {
			continue
		}
		appName := c.GetProperty("karon:app")
		srcDir := c.GetProperty("karon:source_dir")
		comp := buildPQCFFICBOMComponent(c.Name, firstStr(c.Version, "detected"), appName, srcDir, "sbom_ffi_package", c.PURL)
		if !seen[comp.BOMRef] {
			seen[comp.BOMRef] = true
			out = append(out, comp)
		}
	}
	return out
}

func isPQCFFIWrapperPackage(c model.CycloneDXComponent) bool {
	lowName := strings.ToLower(strings.TrimSpace(c.Name))
	if pqcFFIExactPackages[lowName] {
		return true
	}
	if strings.Contains(lowName, "_") && pqcFFIExactPackages[strings.ReplaceAll(lowName, "_", "-")] {
		return true
	}
	if pkg := purlPackageName(c.PURL); pkg != "" {
		if pqcFFIExactPackages[pkg] || pqcFFIExactPackages[strings.ReplaceAll(pkg, "_", "-")] {
			return true
		}
	}
	return false
}

func purlPackageName(purl string) string {
	s := strings.ToLower(strings.TrimSpace(purl))
	if !strings.HasPrefix(s, "pkg:") {
		return ""
	}
	if idx := strings.IndexByte(s, '?'); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.IndexByte(s, '@'); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.LastIndexByte(s, '/'); idx >= 0 {
		return s[idx+1:]
	}
	return ""
}

// ExtractPQCFFIProcessComponents inspects running processes' /proc/<pid>/maps (on Linux) and
// ELF DT_NEEDED dynamic dependencies on proc.Exe for liboqs / oqsprovider runtime linkage.
func ExtractPQCFFIProcessComponents(procs []model.ProcessInfo) []model.CycloneDXComponent {
	procRoot := ""
	if runtime.GOOS == "linux" {
		procRoot = "/proc"
	}
	return extractPQCFFIProcessComponents(procs, procRoot)
}

func extractPQCFFIProcessComponents(procs []model.ProcessInfo, procRoot string) []model.CycloneDXComponent {
	var out []model.CycloneDXComponent
	seen := make(map[string]bool)
	checkedExes := make(map[string][]string)

	addHit := func(libName string, p model.ProcessInfo, source string) {
		comp := buildPQCFFICBOMComponent(libName, "runtime", p.AppName, firstStr(p.ServedDir, p.Cwd), source, "")
		if !seen[comp.BOMRef] {
			seen[comp.BOMRef] = true
			out = append(out, comp)
		}
	}

	for _, p := range procs {
		if procRoot != "" && p.PID > 0 {
			mapsPath := filepath.Join(procRoot, itoaInt32(p.PID), "maps")
			if raw, err := readFileCapped(mapsPath, maxProcMapsBytes); err == nil {
				for _, hit := range ParseProcMapsLibOQS(string(raw)) {
					addHit(hit, p, "proc_maps")
				}
			}
		}
		for _, hit := range inspectProcessELFLibOQS(p, procRoot, checkedExes) {
			addHit(hit, p, "elf_dt_needed")
		}
	}
	return out
}

func inspectProcessELFLibOQS(p model.ProcessInfo, procRoot string, cache map[string][]string) []string {
	exePath := strings.TrimSpace(p.Exe)
	if exePath == "" && procRoot != "" && p.PID > 0 {
		exePath = filepath.Join(procRoot, itoaInt32(p.PID), "exe")
	}
	if exePath == "" {
		return nil
	}
	if cached, ok := cache[exePath]; ok {
		return cached
	}
	hits := InspectELFNeededLibOQS(exePath)
	if len(hits) == 0 && procRoot != "" && p.PID > 0 {
		procExe := filepath.Join(procRoot, itoaInt32(p.PID), "exe")
		if procExe != exePath {
			hits = InspectELFNeededLibOQS(procExe)
		}
	}
	cache[exePath] = hits
	return hits
}

func buildPQCFFICBOMComponent(name, ver, appName, srcDir, source, origPURL string) model.CycloneDXComponent {
	ref := fmt.Sprintf("cbom:pqc:liboqs:%s:%s", sanitizeCBOMRef(strings.ToLower(name)), sanitizeCBOMRef(appName))
	props := []model.CycloneDXProperty{
		{Name: "karon:ecosystem", Value: "cbom"},
		{Name: "karon:scanner", Value: "karon-cbom"},
		{Name: "karon:cbom_asset_type", Value: "related-crypto-material"},
		{Name: "karon:crypto_library", Value: pqcProviderLibOQS},
		{Name: "karon:quantum_status", Value: "quantum_safe"},
		{Name: "karon:pqc_provider", Value: pqcProviderLibOQS},
		{Name: "karon:pqc_ffi", Value: "true"},
		{Name: "karon:pqc_algorithms", Value: pqcAlgorithmsLibOQS},
		{Name: "karon:pqc_detection_source", Value: source},
	}
	if origPURL != "" {
		props = append(props, model.CycloneDXProperty{Name: "karon:crypto_library_purl", Value: origPURL})
	}
	if srcDir != "" {
		props = append(props, model.CycloneDXProperty{Name: "karon:source_dir", Value: srcDir})
	}
	if appName != "" {
		props = append(props, model.CycloneDXProperty{Name: "karon:app", Value: appName})
	}
	return model.CycloneDXComponent{
		BOMRef:  ref,
		Type:    "cryptographic-asset",
		Name:    name,
		Version: firstStr(ver, "runtime"),
		CryptoProperties: &model.CycloneDXCryptoProperties{
			AssetType: "related-crypto-material",
		},
		Properties: props,
	}
}

// AppendPQCFFICBOMComponents appends deduplicated liboqs / Post-Quantum FFI CycloneDX 1.6
// cryptographic-asset components derived from running processes (/proc/maps, ELF DT_NEEDED)
// and SBOM FFI wrapper packages onto bom.
func AppendPQCFFICBOMComponents(bom *model.CycloneDXBOM, procs []model.ProcessInfo) {
	if bom == nil {
		return
	}
	var additions []model.CycloneDXComponent
	additions = append(additions, ExtractPQCFFISBOMComponents(bom.Components)...)
	additions = append(additions, ExtractPQCFFIProcessComponents(procs)...)
	if len(additions) == 0 {
		return
	}
	existing := make(map[string]bool, len(bom.Components))
	for _, c := range bom.Components {
		if c.BOMRef != "" {
			existing[c.BOMRef] = true
		}
	}
	for _, c := range additions {
		if c.BOMRef != "" && existing[c.BOMRef] {
			continue
		}
		if c.BOMRef != "" {
			existing[c.BOMRef] = true
		}
		bom.Components = append(bom.Components, c)
	}
}
