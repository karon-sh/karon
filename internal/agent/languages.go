package agent

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"debug/elf"
	"debug/macho"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

var (
	reRustcVer   = regexp.MustCompile(`rustc\s+(?:version\s+)?(\d+\.\d+\.\d+)`)
	reGCCVer     = regexp.MustCompile(`GCC:\s*\([^)]*\)\s*(\d+\.\d+(?:\.\d+)?)`)
	reClangVer   = regexp.MustCompile(`clang\s+version\s+(\d+\.\d+(?:\.\d+)?)`)
	reScalaJar   = regexp.MustCompile(`scala3?-library(?:_[0-9.]+)?-([0-9]+\.[0-9]+(?:\.[0-9]+)?)\.jar`)
	reGemSpec    = regexp.MustCompile(`^\s{4}([A-Za-z0-9_.\-]+)\s+\(([0-9][^)\s,]*)\)`)
	reMixLockHex = regexp.MustCompile(`"([a-z0-9_]+)":\s*\{:hex,\s*:([a-z0-9_]+),\s*"([^"]+)"`)
	reConanRef   = regexp.MustCompile(`^([A-Za-z0-9_.\-+]+)/([0-9][A-Za-z0-9_.\-+]*)`)
)

type nativeLangDetectResult struct {
	runtime   string // rust, cpp, c, swift
	version   string
	detail    string
	framework string
	servedDir string
}

// isAppBinaryPath returns true when an executable path is outside OS/desktop system directories
// so generic C/C++/Swift binary detection stays high-signal with zero OS daemon noise.
func isAppBinaryPath(exe string) bool {
	if exe == "" {
		return false
	}
	lower := strings.ToLower(filepath.ToSlash(exe))
	nonAppPrefixes := []string{
		"/system/", "/usr/libexec/", "/sbin/", "/usr/sbin/",
		"/bin/", "/usr/bin/", "/lib/", "/usr/lib/", "/lib64/", "/usr/lib64/",
		"/library/", "/applications/", "/opt/homebrew/", "/usr/local/cellar/",
		"c:/windows/", "c:/program files/windows",
	}
	for _, pref := range nonAppPrefixes {
		if strings.HasPrefix(lower, pref) {
			return false
		}
	}
	return true
}

// detectCompiledRust identifies compiled Rust binaries via ELF/Mach-O metadata, cargo-auditable sections,
// bounded rustc version marker scan, or an enclosing Cargo.toml / Cargo.lock project directory.
func (c *ProcessCrawler) detectCompiledRust(exe, cwd string) *nativeLangDetectResult {
	if exe == "" {
		return nil
	}

	cargoDir := findCargoProjectDir(exe, cwd)
	matched, hasAuditable, rustcVer := inspectRustELF(exe)

	if !matched && isAppBinaryPath(exe) {
		matched, hasAuditable = inspectRustMachO(exe)
	}
	if (!matched || rustcVer == "") && (cargoDir != "" || isAppBinaryPath(exe)) {
		if m, ver := scanRustBinaryMarkers(exe); m {
			matched = true
			if ver != "" {
				rustcVer = ver
			}
		}
	}

	if !matched {
		if cargoDir == "" || !strings.HasPrefix(exe, cargoDir) {
			return nil
		}
	}

	servedDir := cargoDir
	if servedDir == "" {
		servedDir = filepath.Dir(exe)
	}
	detail := "Rust compiled binary"
	if rustcVer != "" {
		detail = "rustc " + rustcVer
	}
	if hasAuditable {
		detail += " (cargo-auditable)"
	}
	return &nativeLangDetectResult{
		runtime:   "rust",
		version:   rustcVer,
		detail:    detail,
		framework: detectRustFramework(cargoDir),
		servedDir: servedDir,
	}
}

func findCargoProjectDir(exe, cwd string) string {
	if exeDir := filepath.Dir(exe); exeDir != "" {
		if d := findUpwards(exeDir, "Cargo.toml", 4); d != "" {
			return d
		}
	}
	if cwd != "" {
		return findUpwards(cwd, "Cargo.toml", 3)
	}
	return ""
}

func inspectRustELF(exe string) (matched, hasAuditable bool, rustcVer string) {
	ef, err := elf.Open(exe)
	if err != nil {
		return false, false, ""
	}
	defer ef.Close()

	for _, sec := range ef.Sections {
		switch sec.Name {
		case ".dep-v0":
			matched = true
			hasAuditable = true
		case ".rustc":
			matched = true
		case ".comment":
			if ver := parseRustcCommentSection(sec); ver != "" {
				matched = true
				rustcVer = ver
			}
		}
	}
	if !matched && isAppBinaryPath(exe) && elfHasRustSymbol(ef) {
		matched = true
	}
	return matched, hasAuditable, rustcVer
}

func parseRustcCommentSection(sec *elf.Section) string {
	if sec.Size == 0 || sec.Size >= 64*1024 {
		return ""
	}
	data, err := sec.Data()
	if err != nil {
		return ""
	}
	if m := reRustcVer.FindSubmatch(data); len(m) == 2 {
		return string(m[1])
	}
	return ""
}

func elfHasRustSymbol(ef *elf.File) bool {
	syms, err := ef.Symbols()
	if err != nil {
		return false
	}
	for _, sym := range syms {
		if strings.Contains(sym.Name, "rust_begin_unwind") || strings.Contains(sym.Name, "__rust_alloc") {
			return true
		}
	}
	return false
}

func inspectRustMachO(exe string) (matched, hasAuditable bool) {
	mf, err := macho.Open(exe)
	if err != nil {
		return false, false
	}
	defer mf.Close()

	if mf.Section("__dep-v0") != nil || mf.Section(".dep-v0") != nil {
		return true, true
	}
	if mf.Symtab == nil {
		return false, false
	}
	for _, sym := range mf.Symtab.Syms {
		if strings.Contains(sym.Name, "rust_begin_unwind") || strings.Contains(sym.Name, "__rust_alloc") {
			return true, false
		}
	}
	return false, false
}

func scanRustBinaryMarkers(exe string) (matched bool, rustcVer string) {
	data, err := readFilePrefix(exe, 4<<20)
	if err != nil {
		return false, ""
	}
	if m := reRustcVer.FindSubmatch(data); len(m) == 2 {
		return true, string(m[1])
	}
	if bytes.Contains(data, []byte("rust_begin_unwind")) || bytes.Contains(data, []byte("/rustc/")) {
		return true, ""
	}
	return false, ""
}

func detectRustFramework(cargoDir string) string {
	if cargoDir == "" {
		return ""
	}
	data, err := readFileCapped(filepath.Join(cargoDir, "Cargo.toml"), 1<<20)
	if err != nil {
		return ""
	}
	lower := strings.ToLower(string(data))
	switch {
	case strings.Contains(lower, "axum"):
		return "Axum"
	case strings.Contains(lower, "actix-web"):
		return "Actix Web"
	case strings.Contains(lower, "rocket"):
		return "Rocket"
	case strings.Contains(lower, "tonic"):
		return "Tonic gRPC"
	case strings.Contains(lower, "warp"):
		return "Warp"
	case strings.Contains(lower, "tokio"):
		return "Tokio"
	default:
		return ""
	}
}

// detectCompiledSwift identifies compiled Swift server/app binaries via libswiftCore or Package.swift.
func (c *ProcessCrawler) detectCompiledSwift(exe, cwd string) *nativeLangDetectResult {
	if !isAppBinaryPath(exe) {
		return nil
	}
	pkgDir := findUpwards(filepath.Dir(exe), "Package.swift", 4)
	if pkgDir == "" && cwd != "" {
		pkgDir = findUpwards(cwd, "Package.swift", 3)
	}

	matched := false
	if ef, err := elf.Open(exe); err == nil {
		if libs, err := ef.ImportedLibraries(); err == nil {
			for _, lib := range libs {
				if strings.Contains(strings.ToLower(lib), "libswiftcore") {
					matched = true
					break
				}
			}
		}
		ef.Close()
	}
	if !matched {
		if mf, err := macho.Open(exe); err == nil {
			if libs, err := mf.ImportedLibraries(); err == nil {
				for _, lib := range libs {
					if strings.Contains(strings.ToLower(lib), "libswiftcore") {
						matched = true
						break
					}
				}
			}
			mf.Close()
		}
	}
	if !matched && pkgDir != "" && strings.HasPrefix(exe, pkgDir) {
		matched = true
	}
	if !matched {
		return nil
	}

	servedDir := pkgDir
	if servedDir == "" {
		servedDir = filepath.Dir(exe)
	}
	fw := ""
	if pkgDir != "" {
		if data, err := readFileCapped(filepath.Join(pkgDir, "Package.swift"), 1<<20); err == nil {
			lower := strings.ToLower(string(data))
			switch {
			case strings.Contains(lower, "vapor"):
				fw = "Vapor"
			case strings.Contains(lower, "hummingbird"):
				fw = "Hummingbird"
			}
		}
	}
	return &nativeLangDetectResult{
		runtime:   "swift",
		detail:    "Swift compiled binary",
		framework: fw,
		servedDir: servedDir,
	}
}

// detectCompiledCCPP identifies user-space C/C++ application binaries via ELF/Mach-O libstdc++/libc++,
// compiler .comment metadata (GCC / Clang), or C/C++ project manifests (CMakeLists.txt, conan.lock, vcpkg.json).
func (c *ProcessCrawler) detectCompiledCCPP(exe, cwd string) *nativeLangDetectResult {
	if !isAppBinaryPath(exe) {
		return nil
	}

	projDir := findCCPPProjectDir(exe, cwd)
	isELFOrMachO, isCPP, compilerName, compilerVer := inspectCCPPBinary(exe)

	// Only classify as C/C++ if we have a concrete C++ stdlib link OR an explicit C/C++ project manifest
	if (!isCPP || !isELFOrMachO) && projDir == "" {
		return nil
	}

	rt := "c"
	detail := "C native binary"
	if isCPP {
		rt = "cpp"
		detail = "C++ native binary"
	}
	if compilerName != "" && compilerVer != "" {
		detail = fmt.Sprintf("%s (%s %s)", detail, compilerName, compilerVer)
	}
	servedDir := projDir
	if servedDir == "" {
		servedDir = filepath.Dir(exe)
	}
	return &nativeLangDetectResult{
		runtime:   rt,
		version:   compilerVer,
		detail:    detail,
		framework: detectCCPPBuildSystem(projDir),
		servedDir: servedDir,
	}
}

func findCCPPProjectDir(exe, cwd string) string {
	exeDir := filepath.Dir(exe)
	for _, marker := range []string{"conan.lock", "vcpkg.json", "CMakeLists.txt", "meson.build"} {
		if d := findUpwards(exeDir, marker, 3); d != "" {
			return d
		}
		if cwd != "" {
			if d := findUpwards(cwd, marker, 2); d != "" {
				return d
			}
		}
	}
	return ""
}

func inspectCCPPBinary(exe string) (isELFOrMachO, isCPP bool, compilerName, compilerVer string) {
	if ef, err := elf.Open(exe); err == nil {
		defer ef.Close()
		libs, _ := ef.ImportedLibraries()
		compilerName, compilerVer = parseELFCompilerComment(ef)
		return true, hasCPPLibrary(libs), compilerName, compilerVer
	}
	if mf, err := macho.Open(exe); err == nil {
		defer mf.Close()
		libs, _ := mf.ImportedLibraries()
		return true, hasCPPLibrary(libs), "", ""
	}
	return false, false, "", ""
}

func hasCPPLibrary(libs []string) bool {
	for _, lib := range libs {
		l := strings.ToLower(lib)
		if strings.Contains(l, "libstdc++") || strings.Contains(l, "libc++") {
			return true
		}
	}
	return false
}

func parseELFCompilerComment(ef *elf.File) (name, ver string) {
	sec := ef.Section(".comment")
	if sec == nil || sec.Size == 0 || sec.Size >= 64*1024 {
		return "", ""
	}
	data, err := sec.Data()
	if err != nil {
		return "", ""
	}
	if m := reClangVer.FindSubmatch(data); len(m) == 2 {
		return "Clang", string(m[1])
	}
	if m := reGCCVer.FindSubmatch(data); len(m) == 2 {
		return "GCC", string(m[1])
	}
	return "", ""
}

func detectCCPPBuildSystem(projDir string) string {
	if projDir == "" {
		return ""
	}
	switch {
	case fileExists(filepath.Join(projDir, "conan.lock")):
		return "Conan"
	case fileExists(filepath.Join(projDir, "vcpkg.json")):
		return "vcpkg"
	case fileExists(filepath.Join(projDir, "CMakeLists.txt")):
		return "CMake"
	case fileExists(filepath.Join(projDir, "meson.build")):
		return "Meson"
	default:
		return ""
	}
}

func (c *ProcessCrawler) inspectElixir(pi *model.ProcessInfo, args []string) {
	pi.Runtime = "elixir"
	lowerCmd := strings.ToLower(pi.Cmdline)
	if !strings.Contains(lowerCmd, "elixir") && !strings.Contains(lowerCmd, "mix") && findUpwards(pi.Cwd, "mix.exs", 4) == "" {
		pi.Runtime = "erlang"
	}
	if pi.Runtime == "elixir" {
		if vr := c.execVersion("elixir", "--version"); vr.version != "" {
			pi.RuntimeVersion = vr.version
			pi.RuntimeDetail = vr.detail
		}
	}
	if strings.Contains(lowerCmd, "phx.server") || strings.Contains(lowerCmd, "phoenix") {
		pi.Framework = "Phoenix"
	}
	if d := findUpwards(pi.Cwd, "mix.exs", 5); d != "" {
		pi.ServedDir = d
		if pi.Framework == "" {
			if data, err := readFileCapped(filepath.Join(d, "mix.exs"), 512*1024); err == nil {
				if strings.Contains(string(data), ":phoenix") {
					pi.Framework = "Phoenix"
				}
			}
		}
	} else {
		pi.ServedDir = pi.Cwd
	}
}

func detectPHPFramework(servedDir string) string {
	if servedDir == "" {
		return ""
	}
	if fileExists(filepath.Join(servedDir, "wp-config.php")) || fileExists(filepath.Join(servedDir, "wp-includes", "version.php")) {
		return "WordPress"
	}
	data, err := readFileCapped(filepath.Join(servedDir, "composer.json"), 1<<20)
	if err != nil {
		return ""
	}
	lower := strings.ToLower(string(data))
	switch {
	case strings.Contains(lower, "laravel/framework"):
		return "Laravel"
	case strings.Contains(lower, "symfony/framework-bundle") || strings.Contains(lower, "symfony/http-kernel"):
		return "Symfony"
	case strings.Contains(lower, "drupal/core"):
		return "Drupal"
	case strings.Contains(lower, "magento/product"):
		return "Magento"
	default:
		return ""
	}
}

func readFilePrefix(path string, maxBytes int64) ([]byte, error) {
	f, err := openSafeReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

// --- Native SBOM Lockfile & Binary Extractors for Top 10+ Languages ---

// extractCargoAuditableDeps extracts embedded crates.io dependencies from Rust binaries built with cargo-auditable (.dep-v0).
func extractCargoAuditableDeps(exePath, sourceDir string) []model.CycloneDXComponent {
	ef, err := elf.Open(exePath)
	if err != nil {
		return nil
	}
	defer ef.Close()
	sec := ef.Section(".dep-v0")
	if sec == nil || sec.Size == 0 || sec.Size > uint64(maxManifestReadBytes) {
		return nil
	}
	raw, err := sec.Data()
	if err != nil {
		return nil
	}
	zr, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	defer zr.Close()
	decoded, err := io.ReadAll(io.LimitReader(zr, maxManifestReadBytes))
	if err != nil {
		return nil
	}
	var payload struct {
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return nil
	}
	var comps []model.CycloneDXComponent
	for _, p := range payload.Packages {
		if p.Name == "" || p.Version == "" {
			continue
		}
		comps = append(comps, model.CycloneDXComponent{
			Type:    "library",
			Name:    p.Name,
			Version: p.Version,
			PURL:    fmt.Sprintf("pkg:cargo/%s@%s", p.Name, p.Version),
			Properties: []model.CycloneDXProperty{
				{Name: "karon:source_dir", Value: sourceDir},
				{Name: "karon:ecosystem", Value: "crates.io"},
				{Name: "karon:scanner", Value: "native-cargo-auditable"},
			},
		})
	}
	return comps
}

// extractCargoLock parses Rust Cargo.lock (v1–v4) into pkg:cargo/<name>@<version> CycloneDX components.
func extractCargoLock(lockPath, sourceDir string) []model.CycloneDXComponent {
	data, err := readFileCapped(lockPath, maxManifestReadBytes)
	if err != nil {
		return nil
	}
	var comps []model.CycloneDXComponent
	var name, ver string
	inPkg := false
	flush := func() {
		if inPkg && name != "" && ver != "" {
			comps = append(comps, model.CycloneDXComponent{
				Type:    "library",
				Name:    name,
				Version: ver,
				PURL:    fmt.Sprintf("pkg:cargo/%s@%s", name, ver),
				Properties: []model.CycloneDXProperty{
					{Name: "karon:source_dir", Value: sourceDir},
					{Name: "karon:ecosystem", Value: "crates.io"},
					{Name: "karon:scanner", Value: "native-cargo"},
				},
			})
		}
		name, ver = "", ""
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "[[package]]" {
			flush()
			inPkg = true
			continue
		}
		if strings.HasPrefix(line, "[") && line != "[[package]]" {
			flush()
			inPkg = false
			continue
		}
		if !inPkg {
			continue
		}
		if k, v, ok := parseTOMLKeyVal(line); ok {
			switch k {
			case "name":
				name = v
			case "version":
				ver = v
			}
		}
	}
	flush()
	return comps
}

// extractComposerLock parses PHP composer.lock into pkg:composer/<vendor>/<name>@<version> components.
func extractComposerLock(lockPath, sourceDir string) []model.CycloneDXComponent {
	data, err := readFileCapped(lockPath, maxManifestReadBytes)
	if err != nil {
		return nil
	}
	var lock struct {
		Packages []struct {
			Name    string   `json:"name"`
			Version string   `json:"version"`
			License []string `json:"license"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil
	}
	var comps []model.CycloneDXComponent
	for _, p := range lock.Packages {
		name := strings.TrimSpace(p.Name)
		ver := strings.TrimSpace(p.Version)
		if len(ver) >= 2 && (ver[0] == 'v' || ver[0] == 'V') && ver[1] >= '0' && ver[1] <= '9' {
			ver = ver[1:]
		}
		if name == "" || ver == "" {
			continue
		}
		lic := ""
		if len(p.License) > 0 {
			lic = normalizeLicenseString(strings.Join(p.License, " OR "))
		}
		comps = append(comps, model.CycloneDXComponent{
			Type:     "library",
			Name:     name,
			Version:  ver,
			PURL:     fmt.Sprintf("pkg:composer/%s@%s", name, ver),
			Licenses: model.MakeLicenseChoices(lic),
			Properties: []model.CycloneDXProperty{
				{Name: "karon:source_dir", Value: sourceDir},
				{Name: "karon:ecosystem", Value: "Packagist"},
				{Name: "karon:scanner", Value: "native-composer"},
			},
		})
	}
	return comps
}

// extractGemfileLock parses Ruby Bundler Gemfile.lock specs into pkg:gem/<name>@<version> components.
func extractGemfileLock(lockPath, sourceDir string) []model.CycloneDXComponent {
	data, err := readFileCapped(lockPath, maxManifestReadBytes)
	if err != nil {
		return nil
	}
	var comps []model.CycloneDXComponent
	seen := map[string]bool{}
	inSpecs := false

	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		raw := scanner.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "specs:" {
			inSpecs = true
			continue
		}
		if trimmed == "" || (!strings.HasPrefix(raw, " ") && trimmed != "") {
			inSpecs = false
			continue
		}
		if !inSpecs {
			continue
		}
		if m := reGemSpec.FindStringSubmatch(raw); len(m) == 3 {
			name, ver := m[1], m[2]
			k := name + "@" + ver
			if seen[k] {
				continue
			}
			seen[k] = true
			comps = append(comps, model.CycloneDXComponent{
				Type:    "library",
				Name:    name,
				Version: ver,
				PURL:    fmt.Sprintf("pkg:gem/%s@%s", name, ver),
				Properties: []model.CycloneDXProperty{
					{Name: "karon:source_dir", Value: sourceDir},
					{Name: "karon:ecosystem", Value: "RubyGems"},
					{Name: "karon:scanner", Value: "native-bundler"},
				},
			})
		}
	}
	return comps
}

// extractPythonTOMLLock parses modern Python poetry.lock and uv.lock files into pkg:pypi/<name>@<version>.
func extractPythonTOMLLock(lockPath, sourceDir, scannerName string) []model.CycloneDXComponent {
	data, err := readFileCapped(lockPath, maxManifestReadBytes)
	if err != nil {
		return nil
	}
	var comps []model.CycloneDXComponent
	var name, ver string
	inPkg := false
	flush := func() {
		if inPkg && name != "" && ver != "" {
			low := strings.ToLower(name)
			comps = append(comps, model.CycloneDXComponent{
				Type:    "library",
				Name:    low,
				Version: ver,
				PURL:    fmt.Sprintf("pkg:pypi/%s@%s", low, ver),
				Properties: []model.CycloneDXProperty{
					{Name: "karon:source_dir", Value: sourceDir},
					{Name: "karon:ecosystem", Value: "PyPI"},
					{Name: "karon:scanner", Value: scannerName},
				},
			})
		}
		name, ver = "", ""
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "[[package]]" {
			flush()
			inPkg = true
			continue
		}
		if strings.HasPrefix(line, "[") && line != "[[package]]" {
			flush()
			inPkg = false
			continue
		}
		if !inPkg {
			continue
		}
		if k, v, ok := parseTOMLKeyVal(line); ok {
			switch k {
			case "name":
				name = v
			case "version":
				ver = v
			}
		}
	}
	flush()
	return comps
}

// extractPipfileLock parses Pipenv Pipfile.lock into pkg:pypi/<name>@<version>.
func extractPipfileLock(lockPath, sourceDir string) []model.CycloneDXComponent {
	data, err := readFileCapped(lockPath, maxManifestReadBytes)
	if err != nil {
		return nil
	}
	var lock struct {
		Default map[string]struct {
			Version string `json:"version"`
		} `json:"default"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil
	}
	var comps []model.CycloneDXComponent
	for name, entry := range lock.Default {
		rawVer := strings.TrimSpace(entry.Version)
		if !strings.HasPrefix(rawVer, "==") {
			continue
		}
		ver := strings.TrimSpace(strings.TrimPrefix(rawVer, "=="))
		if strings.TrimSpace(name) == "" || ver == "" || strings.ContainsAny(ver, "*<>!=~ ,") {
			continue
		}
		low := strings.ToLower(strings.TrimSpace(name))
		comps = append(comps, model.CycloneDXComponent{
			Type:    "library",
			Name:    low,
			Version: ver,
			PURL:    fmt.Sprintf("pkg:pypi/%s@%s", low, ver),
			Properties: []model.CycloneDXProperty{
				{Name: "karon:source_dir", Value: sourceDir},
				{Name: "karon:ecosystem", Value: "PyPI"},
				{Name: "karon:scanner", Value: "native-pipenv"},
			},
		})
	}
	return comps
}

// extractGradleLockfile parses Gradle gradle.lockfile (group:artifact:version=configs) into pkg:maven/...
func extractGradleLockfile(lockPath, sourceDir string) []model.CycloneDXComponent {
	data, err := readFileCapped(lockPath, maxManifestReadBytes)
	if err != nil {
		return nil
	}
	var comps []model.CycloneDXComponent
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "empty=") {
			continue
		}
		coord, _, _ := strings.Cut(line, "=")
		parts := strings.Split(coord, ":")
		if len(parts) < 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
			continue
		}
		comps = append(comps, model.CycloneDXComponent{
			Type:    "library",
			Group:   parts[0],
			Name:    parts[0] + ":" + parts[1],
			Version: parts[2],
			PURL:    fmt.Sprintf("pkg:maven/%s/%s@%s", parts[0], parts[1], parts[2]),
			Properties: []model.CycloneDXProperty{
				{Name: "karon:source_dir", Value: sourceDir},
				{Name: "karon:ecosystem", Value: "Maven"},
				{Name: "karon:scanner", Value: "native-gradle"},
			},
		})
	}
	return comps
}

// extractConanLock parses C/C++ Conan v2 (requires[]) and v1 (graph_lock.nodes) conan.lock into pkg:conan/...
func extractConanLock(lockPath, sourceDir string) []model.CycloneDXComponent {
	data, err := readFileCapped(lockPath, maxManifestReadBytes)
	if err != nil {
		return nil
	}
	var lock struct {
		Requires  []string `json:"requires"`
		GraphLock struct {
			Nodes map[string]struct {
				Ref string `json:"ref"`
			} `json:"nodes"`
		} `json:"graph_lock"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil
	}
	var refs []string
	refs = append(refs, lock.Requires...)
	for _, n := range lock.GraphLock.Nodes {
		if n.Ref != "" {
			refs = append(refs, n.Ref)
		}
	}
	seen := map[string]bool{}
	var comps []model.CycloneDXComponent
	for _, ref := range refs {
		m := reConanRef.FindStringSubmatch(strings.TrimSpace(ref))
		if len(m) != 3 {
			continue
		}
		name, ver := m[1], m[2]
		if seen[name+"@"+ver] {
			continue
		}
		seen[name+"@"+ver] = true
		comps = append(comps, model.CycloneDXComponent{
			Type:    "library",
			Name:    name,
			Version: ver,
			PURL:    fmt.Sprintf("pkg:conan/%s@%s", name, ver),
			Properties: []model.CycloneDXProperty{
				{Name: "karon:source_dir", Value: sourceDir},
				{Name: "karon:ecosystem", Value: "Conan"},
				{Name: "karon:scanner", Value: "native-conan"},
			},
		})
	}
	return comps
}

// extractVcpkgJSON parses C/C++ vcpkg.json manifests (overrides + dependency version>= pins).
func extractVcpkgJSON(path, sourceDir string) []model.CycloneDXComponent {
	data, err := readFileCapped(path, maxManifestReadBytes)
	if err != nil {
		return nil
	}
	var doc struct {
		Overrides []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"overrides"`
		Dependencies []json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil
	}
	seen := map[string]bool{}
	var comps []model.CycloneDXComponent
	add := func(name, ver string) {
		name, ver = strings.TrimSpace(name), strings.TrimSpace(ver)
		if name == "" || ver == "" || seen[name+"@"+ver] {
			return
		}
		seen[name+"@"+ver] = true
		comps = append(comps, model.CycloneDXComponent{
			Type:    "library",
			Name:    name,
			Version: ver,
			PURL:    fmt.Sprintf("pkg:generic/%s@%s", name, ver),
			Properties: []model.CycloneDXProperty{
				{Name: "karon:source_dir", Value: sourceDir},
				{Name: "karon:ecosystem", Value: "vcpkg"},
				{Name: "karon:scanner", Value: "native-vcpkg"},
			},
		})
	}
	for _, ov := range doc.Overrides {
		add(ov.Name, ov.Version)
	}
	for _, raw := range doc.Dependencies {
		var obj struct {
			Name       string `json:"name"`
			VersionGTE string `json:"version>="`
		}
		if json.Unmarshal(raw, &obj) == nil && obj.Name != "" && obj.VersionGTE != "" {
			add(obj.Name, obj.VersionGTE)
		}
	}
	return comps
}

// extractMixLock parses Elixir mix.lock Hex packages into pkg:hex/<name>@<version>.
func extractMixLock(lockPath, sourceDir string) []model.CycloneDXComponent {
	data, err := readFileCapped(lockPath, maxManifestReadBytes)
	if err != nil {
		return nil
	}
	matches := reMixLockHex.FindAllStringSubmatch(string(data), -1)
	var comps []model.CycloneDXComponent
	for _, m := range matches {
		if len(m) != 4 {
			continue
		}
		pkg, ver := m[2], m[3]
		comps = append(comps, model.CycloneDXComponent{
			Type:    "library",
			Name:    pkg,
			Version: ver,
			PURL:    fmt.Sprintf("pkg:hex/%s@%s", pkg, ver),
			Properties: []model.CycloneDXProperty{
				{Name: "karon:source_dir", Value: sourceDir},
				{Name: "karon:ecosystem", Value: "Hex"},
				{Name: "karon:scanner", Value: "native-hex"},
			},
		})
	}
	return comps
}

// extractSwiftPackageResolved parses Swift Package Manager Package.resolved (v2/v3) into pkg:swift/...
func extractSwiftPackageResolved(path, sourceDir string) []model.CycloneDXComponent {
	data, err := readFileCapped(path, maxManifestReadBytes)
	if err != nil {
		return nil
	}
	var doc struct {
		Pins []struct {
			Identity string `json:"identity"`
			Location string `json:"location"`
			State    struct {
				Version string `json:"version"`
			} `json:"state"`
		} `json:"pins"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil
	}
	var comps []model.CycloneDXComponent
	for _, pin := range doc.Pins {
		ver := strings.TrimSpace(pin.State.Version)
		if pin.Identity == "" || ver == "" {
			continue
		}
		// Derive GitHub/URL namespace safely (stripping any embedded git credentials first)
		cleanLoc := SanitizeRepoURL(pin.Location)
		lowLoc := strings.ToLower(cleanLoc)
		if strings.HasPrefix(lowLoc, "https://") {
			cleanLoc = cleanLoc[len("https://"):]
		} else if strings.HasPrefix(lowLoc, "http://") {
			cleanLoc = cleanLoc[len("http://"):]
		}
		cleanLoc = strings.TrimRight(strings.TrimSuffix(cleanLoc, ".git"), "/")
		purl := fmt.Sprintf("pkg:swift/%s@%s", pin.Identity, ver)
		if cleanLoc != "" {
			purl = fmt.Sprintf("pkg:swift/%s@%s", cleanLoc, ver)
		}
		comps = append(comps, model.CycloneDXComponent{
			Type:    "library",
			Name:    pin.Identity,
			Version: ver,
			PURL:    purl,
			Properties: []model.CycloneDXProperty{
				{Name: "karon:source_dir", Value: sourceDir},
				{Name: "karon:ecosystem", Value: "SwiftURL"},
				{Name: "karon:scanner", Value: "native-swiftpm"},
			},
		})
	}
	return comps
}

func parseTOMLKeyVal(line string) (string, string, bool) {
	lhs, rhs, ok := strings.Cut(line, "=")
	if !ok {
		return "", "", false
	}
	key := strings.TrimSpace(lhs)
	if key == "" {
		return "", "", false
	}
	return key, parseTOMLStringVal(lhs + "=" + rhs), true
}

func parseTOMLStringVal(line string) string {
	_, rhs, ok := strings.Cut(line, "=")
	if !ok {
		return ""
	}
	rhs = strings.TrimSpace(rhs)
	if len(rhs) == 0 {
		return ""
	}
	if rhs[0] == '"' || rhs[0] == '\'' {
		quote := rhs[0]
		for i := 1; i < len(rhs); i++ {
			if quote == '"' && rhs[i] == '\\' && i+1 < len(rhs) {
				i++
				continue
			}
			if rhs[i] == quote {
				return rhs[1:i]
			}
		}
		return strings.Trim(rhs, `"'`)
	}
	if idx := strings.IndexByte(rhs, '#'); idx >= 0 {
		rhs = rhs[:idx]
	}
	return strings.TrimSpace(rhs)
}
