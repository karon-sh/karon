package agent

import (
	"archive/zip"
	"bufio"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/karon-sh/karon/internal/model"
	"github.com/karon-sh/karon/internal/version"
)

const maxManifestReadBytes int64 = 16 << 20 // 16 MB safety cap per manifest/lockfile

var (
	reReqLine     = regexp.MustCompile(`^([A-Za-z0-9_.\-]+)(?:\[[A-Za-z0-9_,.\-\s]+\])?\s*==\s*([A-Za-z0-9_.\-+]+)`)
	reExactSemver = regexp.MustCompile(`^\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9.\-]+)?(?:\+[A-Za-z0-9.\-]+)?$`)
	reJarFile     = regexp.MustCompile(`^([a-zA-Z0-9_.\-]+?)-(\d+\.\d+(?:\.\d+)?(?:[-.][A-Za-z0-9]+)?)\.jar$`)
)

// SBOMCollector extracts OS, runtime, and library dependencies using Syft (when available)
// plus built-in native extractors (Go buildinfo, npm, Maven/JAR, Python, dpkg/apk/rpm).
type SBOMCollector struct {
	cfg           *Config
	syftAvailable bool
	syftVersion   string
}

func NewSBOMCollector(cfg *Config) *SBOMCollector {
	sc := &SBOMCollector{cfg: cfg}
	if cfg.Scan.UseSyft {
		sc.detectSyft()
	}
	return sc
}

func (s *SBOMCollector) detectSyft() {
	path, err := exec.LookPath(s.cfg.Scan.SyftPath)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").CombinedOutput()
	if err != nil {
		return
	}
	s.syftAvailable = true
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(strings.ToLower(line), "version:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				s.syftVersion = strings.TrimSpace(parts[1])
				break
			}
		}
	}
	if s.syftVersion == "" {
		s.syftVersion = "installed"
	}
}

type bomBuilder struct {
	bom  *model.CycloneDXBOM
	seen map[string]bool
}

func newBOMBuilder(bom *model.CycloneDXBOM) *bomBuilder {
	return &bomBuilder{bom: bom, seen: make(map[string]bool)}
}

func (b *bomBuilder) add(c model.CycloneDXComponent) {
	if c.Name == "" {
		return
	}
	key := c.Type + "|" + c.PURL + "|" + c.Name + "|" + c.Version + "|" + c.GetProperty("karon:source_dir") + "|" + c.GetProperty("karon:app")
	if b.seen[key] {
		return
	}
	b.seen[key] = true
	if c.BOMRef == "" {
		if c.PURL != "" {
			c.BOMRef = c.PURL
		} else {
			c.BOMRef = fmt.Sprintf("%s:%s@%s", c.Type, c.Name, c.Version)
		}
	}
	b.bom.Components = append(b.bom.Components, c)
}

func (b *bomBuilder) addForApp(c model.CycloneDXComponent, appName string) {
	if appName != "" && c.GetProperty("karon:app") == "" {
		c.Properties = append(c.Properties, model.CycloneDXProperty{Name: "karon:app", Value: appName})
	}
	b.add(c)
}

// Collect builds a CycloneDX 1.6 SBOM (+ ML-BOM / CBOM) scoped to the host OS and all discovered live process served folders/binaries.
func (s *SBOMCollector) Collect(host model.HostInfo, procs []model.ProcessInfo) (model.CycloneDXBOM, model.ScannerInfo) {
	start := time.Now()
	bom := s.newBaseBOM()
	builder := newBOMBuilder(&bom)

	addHostOSComponent(builder, host)
	addRuntimeComponents(builder, procs)

	var scannedPaths []string
	if s.cfg.Scan.ScanServedDirs {
		scannedPaths = s.scanServedProcesses(builder, procs)
	}
	if s.cfg.Scan.ScanOSPackages {
		addOSPackageComponents(builder, host)
	}
	for _, c := range ExtractMLBOMComponents(procs) {
		builder.add(c)
	}
	if loaded := CollectLoadedArtifactsForPIDs(procs); len(loaded) > 0 {
		MarkLoadedSBOMComponents(bom.Components, loaded)
	}
	if staticImports := CollectStaticImportsForProcesses(procs); len(staticImports) > 0 {
		MarkStaticallyImportedSBOMComponents(bom.Components, staticImports)
	}
	AppendCBOMComponents(&bom, nil)
	AppendPQCFFICBOMComponents(&bom, procs)

	return bom, model.ScannerInfo{
		SyftAvailable: s.syftAvailable,
		SyftVersion:   s.syftVersion,
		ScannedPaths:  scannedPaths,
		DurationMS:    time.Since(start).Milliseconds(),
	}
}

func (s *SBOMCollector) newBaseBOM() model.CycloneDXBOM {
	bom := model.CycloneDXBOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: "urn:uuid:" + uuid.NewString(),
		Version:      1,
		Metadata: model.CycloneDXMetadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools: []model.CycloneDXTool{
				{Vendor: "Karon", Name: "karon-agent", Version: version.Normalized()},
			},
			Component: &model.CycloneDXComponent{
				BOMRef:  "app:" + s.cfg.App.Name,
				Type:    "application",
				Name:    s.cfg.App.Name,
				Version: s.cfg.App.Environment,
			},
		},
	}
	if s.syftAvailable {
		bom.Metadata.Tools = append(bom.Metadata.Tools, model.CycloneDXTool{
			Vendor:  "Anchore",
			Name:    "syft",
			Version: s.syftVersion,
		})
	}
	return bom
}

func addHostOSComponent(builder *bomBuilder, host model.HostInfo) {
	if host.OSName == "" {
		return
	}
	builder.add(model.CycloneDXComponent{
		Type:    "operating-system",
		Name:    host.OSName,
		Version: host.OSVersion,
		Properties: []model.CycloneDXProperty{
			{Name: "karon:ecosystem", Value: "os"},
			{Name: "karon:distro", Value: host.OSDistro},
			{Name: "karon:kernel", Value: host.KernelVersion},
			{Name: "karon:scanner", Value: "native"},
		},
	})
}

func addRuntimeComponents(builder *bomBuilder, procs []model.ProcessInfo) {
	for _, p := range procs {
		if p.Runtime == "" || p.RuntimeVersion == "" {
			continue
		}
		builder.addForApp(model.CycloneDXComponent{
			Type:    "platform",
			Name:    p.Runtime,
			Version: p.RuntimeVersion,
			PURL:    runtimePURL(p.Runtime, p.RuntimeVersion),
			Properties: []model.CycloneDXProperty{
				{Name: "karon:ecosystem", Value: "runtime"},
				{Name: "karon:source_dir", Value: p.ServedDir},
				{Name: "karon:scanner", Value: "native"},
			},
		}, p.AppName)
	}
}

func (s *SBOMCollector) scanServedProcesses(builder *bomBuilder, procs []model.ProcessInfo) []string {
	var scannedPaths []string
	scannedDirs := make(map[string]bool)
	scannedBins := make(map[string]bool)

	for _, p := range procs {
		if jarPath := s.scanProcessBinaryAndJar(builder, p, scannedBins); jarPath != "" {
			scannedPaths = append(scannedPaths, jarPath)
		}
		if dirPath := s.scanProcessServedDir(builder, p, scannedDirs); dirPath != "" {
			scannedPaths = append(scannedPaths, dirPath)
		}
	}
	return scannedPaths
}

func (s *SBOMCollector) scanProcessBinaryAndJar(builder *bomBuilder, p model.ProcessInfo, scannedBins map[string]bool) string {
	binKey := p.Exe + "|" + p.AppName
	if p.Runtime == "go" && p.Exe != "" && !scannedBins[binKey] {
		scannedBins[binKey] = true
		for _, c := range extractGoBinaryDeps(p.Exe, p.ServedDir) {
			builder.addForApp(c, p.AppName)
		}
	}
	if p.Runtime == "rust" && p.Exe != "" && !scannedBins[binKey] {
		scannedBins[binKey] = true
		for _, c := range extractCargoAuditableDeps(p.Exe, p.ServedDir) {
			builder.addForApp(c, p.AppName)
		}
	}
	return s.scanProcessJar(builder, p, scannedBins)
}

func (s *SBOMCollector) scanProcessJar(builder *bomBuilder, p model.ProcessInfo, scannedBins map[string]bool) string {
	isJVM := p.Runtime == "java" || p.Runtime == "kotlin" || p.Runtime == "scala"
	if !isJVM || !strings.HasSuffix(p.Entrypoint, ".jar") {
		return ""
	}
	jarPath := filepath.Join(p.ServedDir, p.Entrypoint)
	jarKey := jarPath + "|" + p.AppName
	if !fileExists(jarPath) || scannedBins[jarKey] {
		return ""
	}
	scannedBins[jarKey] = true
	var comps []model.CycloneDXComponent
	if s.syftAvailable {
		comps = s.runSyft("file:"+jarPath, p.ServedDir)
	} else {
		comps = extractJarDeps(jarPath, p.ServedDir)
	}
	for _, c := range comps {
		builder.addForApp(c, p.AppName)
	}
	return jarPath
}

func isSkippedSBOMDir(dir string) bool {
	return dir == "" || dir == "/" || dir == "/tmp" || dir == "/usr" || dir == "/bin" || dir == "/var"
}

func (s *SBOMCollector) scanProcessServedDir(builder *bomBuilder, p model.ProcessInfo, scannedDirs map[string]bool) string {
	dir := p.ServedDir
	if isSkippedSBOMDir(dir) {
		return ""
	}
	// Scope directory deduplication by app name so multiple Kubernetes pods on the same
	// host using identical WORKDIR paths (e.g. /app) are each scanned in their own mount namespace.
	scanKey := dir
	if p.AppName != "" {
		scanKey = p.AppName + "|" + dir
	}
	if scannedDirs[scanKey] || len(scannedDirs) >= s.cfg.Scan.MaxSBOMDirs {
		return ""
	}
	accessDir := resolveAccessibleDir(p.PID, dir)
	if accessDir == "" {
		return ""
	}
	scannedDirs[scanKey] = true

	var dirComps []model.CycloneDXComponent
	if s.syftAvailable {
		dirComps = s.runSyft("dir:"+accessDir, dir)
	}
	if len(dirComps) == 0 {
		dirComps = extractNativeDirDeps(accessDir, dir)
	}
	for _, c := range dirComps {
		builder.addForApp(c, p.AppName)
	}
	addFrontendBundleComponents(builder, accessDir, dir, p.AppName)
	return dir
}

func addFrontendBundleComponents(builder *bomBuilder, accessDir, logicalDir, appName string) {
	for _, c := range extractFrontendBundleDeps(accessDir) {
		for i := range c.Properties {
			if c.Properties[i].Name == "karon:source_dir" {
				c.Properties[i].Value = logicalDir
			}
		}
		builder.addForApp(c, appName)
	}
}

func addOSPackageComponents(builder *bomBuilder, host model.HostInfo) {
	switch runtime.GOOS {
	case "linux":
		for _, c := range extractLinuxOSPackages(host.OSDistro) {
			builder.add(c)
		}
	case "aix":
		for _, c := range collectAIXLPPPackages() {
			builder.add(c)
		}
	}
}

// resolveAccessibleDir returns the process's own mount-namespace path (/proc/<pid>/root<dir>)
// on Linux when inspecting another process (e.g., containers from a hostPID DaemonSet),
// falling back to dir directly when readable locally.
func resolveAccessibleDir(pid int32, dir string) string {
	if runtime.GOOS == "linux" && pid > 0 && int(pid) != os.Getpid() && filepath.IsAbs(dir) {
		procDir := filepath.Join(fmt.Sprintf("/proc/%d/root", pid), dir)
		if dirExists(procDir) {
			return procDir
		}
	}
	if dirExists(dir) {
		return dir
	}
	return ""
}

func (s *SBOMCollector) runSyft(target string, sourceDir string) []model.CycloneDXComponent {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	var cmd *exec.Cmd
	if niceBin, err := exec.LookPath("nice"); err == nil {
		cmd = exec.CommandContext(ctx, niceBin, "-n", "19", s.cfg.Scan.SyftPath, target, "-o", "cyclonedx-json", "-q")
	} else {
		cmd = exec.CommandContext(ctx, s.cfg.Scan.SyftPath, target, "-o", "cyclonedx-json", "-q")
	}
	cmd.Env = append(os.Environ(), "GOMAXPROCS=1")
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		return nil
	}

	return parseSyftCycloneDX(out, sourceDir)
}

// parseSyftCycloneDX parses components from Syft CycloneDX 1.4, 1.5, and 1.6 JSON outputs
// (ignoring schema differences in metadata.tools between 1.5 arrays and 1.6 objects).
func parseSyftCycloneDX(out []byte, sourceDir string) []model.CycloneDXComponent {
	var parsed struct {
		Components []model.CycloneDXComponent `json:"components"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		return nil
	}

	var comps []model.CycloneDXComponent
	for _, c := range parsed.Components {
		if c.Name == "" || c.Version == "" {
			continue
		}
		c.Properties = append(c.Properties,
			model.CycloneDXProperty{Name: "karon:source_dir", Value: sourceDir},
			model.CycloneDXProperty{Name: "karon:ecosystem", Value: ecosystemFromPURL(c.PURL)},
			model.CycloneDXProperty{Name: "karon:scanner", Value: "syft"},
		)
		comps = append(comps, c)
	}
	return comps
}

func readFileCapped(path string, maxBytes int64) ([]byte, error) {
	f, err := openSafeReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d byte safety limit", path, maxBytes)
	}
	return io.ReadAll(io.LimitReader(f, maxBytes+1))
}

// --- Native Fallback Extractors (zero external binaries required) ---

func extractGoBinaryDeps(exePath, sourceDir string) []model.CycloneDXComponent {
	bi, err := buildinfo.ReadFile(exePath)
	if err != nil {
		return nil
	}
	var comps []model.CycloneDXComponent
	for _, dep := range bi.Deps {
		ver := strings.TrimPrefix(dep.Version, "v")
		if dep.Replace != nil && dep.Replace.Version != "" {
			ver = strings.TrimPrefix(dep.Replace.Version, "v")
		}
		if ver == "" || ver == "(devel)" {
			continue
		}
		comps = append(comps, model.CycloneDXComponent{
			Type:    "library",
			Name:    dep.Path,
			Version: ver,
			PURL:    fmt.Sprintf("pkg:golang/%s@v%s", dep.Path, ver),
			Properties: []model.CycloneDXProperty{
				{Name: "karon:source_dir", Value: sourceDir},
				{Name: "karon:ecosystem", Value: "Go"},
				{Name: "karon:scanner", Value: "native-gobuildinfo"},
			},
		})
	}
	return comps
}

type dirManifestExtractor struct {
	filename string
	extract  func(path, logicalDir string) []model.CycloneDXComponent
}

var directDirManifestExtractors = []dirManifestExtractor{
	{filename: "go.mod", extract: extractGoMod},
	{filename: "Cargo.lock", extract: extractCargoLock},
	{filename: "composer.lock", extract: extractComposerLock},
	{filename: "Gemfile.lock", extract: extractGemfileLock},
	{filename: "conan.lock", extract: extractConanLock},
	{filename: "vcpkg.json", extract: extractVcpkgJSON},
	{filename: "mix.lock", extract: extractMixLock},
	{filename: "Package.resolved", extract: extractSwiftPackageResolved},
}

func extractNativeDirDeps(accessDir, logicalDir string) []model.CycloneDXComponent {
	var comps []model.CycloneDXComponent

	comps = append(comps, extractNodeDirDeps(accessDir, logicalDir)...)
	comps = append(comps, extractPythonDirDeps(accessDir, logicalDir)...)
	comps = append(comps, extractJVMDirDeps(accessDir, logicalDir)...)

	for _, ext := range directDirManifestExtractors {
		if manifestPath := filepath.Join(accessDir, ext.filename); fileExists(manifestPath) {
			comps = append(comps, ext.extract(manifestPath, logicalDir)...)
		}
	}

	// .NET / Windows IIS: *.deps.json, packages.config, *.csproj (NuGet)
	comps = append(comps, extractNuGetDeps(accessDir, logicalDir)...)

	// Enrich npm components with SPDX licenses from node_modules/*/package.json where missing
	return enrichNpmNodeModulesLicenses(accessDir, comps)
}

func extractNodeDirDeps(accessDir, logicalDir string) []model.CycloneDXComponent {
	if lockPath := filepath.Join(accessDir, "package-lock.json"); fileExists(lockPath) {
		return extractPackageLock(lockPath, logicalDir)
	}
	if yarnPath := filepath.Join(accessDir, "yarn.lock"); fileExists(yarnPath) {
		return parseYarnLock(yarnPath, logicalDir)
	}
	if pnpmPath := filepath.Join(accessDir, "pnpm-lock.yaml"); fileExists(pnpmPath) {
		return parsePnpmLock(pnpmPath, logicalDir)
	}
	if pkgPath := filepath.Join(accessDir, "package.json"); fileExists(pkgPath) {
		return extractPackageJSON(pkgPath, logicalDir)
	}
	return nil
}

func extractPythonDirDeps(accessDir, logicalDir string) []model.CycloneDXComponent {
	if poetryPath := filepath.Join(accessDir, "poetry.lock"); fileExists(poetryPath) {
		return extractPythonTOMLLock(poetryPath, logicalDir, "native-poetry")
	}
	if uvPath := filepath.Join(accessDir, "uv.lock"); fileExists(uvPath) {
		return extractPythonTOMLLock(uvPath, logicalDir, "native-uv")
	}
	if pipfilePath := filepath.Join(accessDir, "Pipfile.lock"); fileExists(pipfilePath) {
		return extractPipfileLock(pipfilePath, logicalDir)
	}
	if reqPath := filepath.Join(accessDir, "requirements.txt"); fileExists(reqPath) {
		return extractRequirementsTxt(reqPath, logicalDir)
	}
	return nil
}

func extractJVMDirDeps(accessDir, logicalDir string) []model.CycloneDXComponent {
	jvmDirs := []string{accessDir}
	switch strings.ToLower(filepath.Base(accessDir)) {
	case "lib", "libs", "target", "build", "dist":
		if parent := filepath.Dir(accessDir); parent != "" && parent != "/" && parent != accessDir {
			jvmDirs = append(jvmDirs, parent)
		}
	}
	var comps []model.CycloneDXComponent
	for _, jd := range jvmDirs {
		if pomPath := filepath.Join(jd, "pom.xml"); fileExists(pomPath) {
			comps = append(comps, extractPomXML(pomPath, logicalDir)...)
			break
		}
	}
	for _, jd := range jvmDirs {
		if gradlePath := filepath.Join(jd, "gradle.lockfile"); fileExists(gradlePath) {
			comps = append(comps, extractGradleLockfile(gradlePath, logicalDir)...)
			break
		}
	}
	return comps
}

func extractPackageLock(lockPath, sourceDir string) []model.CycloneDXComponent {
	data, err := readFileCapped(lockPath, maxManifestReadBytes)
	if err != nil {
		return nil
	}
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
			License string `json:"license"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil
	}

	var comps []model.CycloneDXComponent
	seen := make(map[string]bool)

	addNpm := func(name, ver, lic string) {
		name = strings.TrimSpace(name)
		ver = strings.TrimSpace(ver)
		if !isValidNpmPackageName(name) || hasInvalidPURLToken(ver) || strings.Contains(ver, "@") {
			return
		}
		k := name + "@" + ver
		if seen[k] {
			return
		}
		seen[k] = true
		comps = append(comps, model.CycloneDXComponent{
			Type:     "library",
			Name:     name,
			Version:  ver,
			PURL:     npmPURL(name, ver),
			Licenses: model.MakeLicenseChoices(normalizeLicenseString(lic)),
			Properties: []model.CycloneDXProperty{
				{Name: "karon:source_dir", Value: sourceDir},
				{Name: "karon:ecosystem", Value: "npm"},
				{Name: "karon:scanner", Value: "native-npm"},
			},
		})
	}

	for pathKey, pkg := range lock.Packages {
		if pathKey == "" || pkg.Version == "" {
			continue
		}
		idx := strings.LastIndex(pathKey, "node_modules/")
		if idx == -1 {
			continue
		}
		name := pathKey[idx+len("node_modules/"):]
		addNpm(name, pkg.Version, pkg.License)
	}
	if len(comps) == 0 {
		for name, dep := range lock.Dependencies {
			addNpm(name, dep.Version, "")
		}
	}
	return comps
}

func extractPackageJSON(pkgPath, sourceDir string) []model.CycloneDXComponent {
	data, err := readFileCapped(pkgPath, maxManifestReadBytes)
	if err != nil {
		return nil
	}
	var pkg struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return nil
	}
	var comps []model.CycloneDXComponent
	for name, rawVer := range pkg.Dependencies {
		name = strings.TrimSpace(name)
		if !isValidNpmPackageName(name) {
			continue
		}
		ver := strings.TrimPrefix(strings.TrimLeft(strings.TrimSpace(rawVer), "^~>=< "), "v")
		if !reExactSemver.MatchString(ver) {
			continue
		}
		comps = append(comps, model.CycloneDXComponent{
			Type:    "library",
			Name:    name,
			Version: ver,
			PURL:    npmPURL(name, ver),
			Properties: []model.CycloneDXProperty{
				{Name: "karon:source_dir", Value: sourceDir},
				{Name: "karon:ecosystem", Value: "npm"},
				{Name: "karon:scanner", Value: "native-npm"},
			},
		})
	}
	return comps
}

func extractRequirementsTxt(reqPath, sourceDir string) []model.CycloneDXComponent {
	f, err := openSafeReadOnly(reqPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	var comps []model.CycloneDXComponent
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if m := reReqLine.FindStringSubmatch(line); len(m) == 3 {
			name := strings.ToLower(m[1])
			ver := m[2]
			comps = append(comps, model.CycloneDXComponent{
				Type:    "library",
				Name:    name,
				Version: ver,
				PURL:    fmt.Sprintf("pkg:pypi/%s@%s", name, ver),
				Properties: []model.CycloneDXProperty{
					{Name: "karon:source_dir", Value: sourceDir},
					{Name: "karon:ecosystem", Value: "PyPI"},
					{Name: "karon:scanner", Value: "native-pip"},
				},
			})
		}
	}
	return comps
}

func extractPomXML(pomPath, sourceDir string) []model.CycloneDXComponent {
	data, err := readFileCapped(pomPath, maxManifestReadBytes)
	if err != nil {
		return nil
	}
	var pom struct {
		Dependencies []struct {
			GroupID    string `xml:"groupId"`
			ArtifactID string `xml:"artifactId"`
			Version    string `xml:"version"`
		} `xml:"dependencies>dependency"`
	}
	if err := xml.Unmarshal(data, &pom); err != nil {
		return nil
	}
	var comps []model.CycloneDXComponent
	for _, d := range pom.Dependencies {
		grp := strings.TrimSpace(d.GroupID)
		art := strings.TrimSpace(d.ArtifactID)
		ver := strings.TrimSpace(d.Version)
		if grp == "" || art == "" || ver == "" || strings.HasPrefix(ver, "${") ||
			hasInvalidPURLToken(grp) || hasInvalidPURLToken(art) || hasInvalidPURLToken(ver) ||
			strings.Contains(grp, "@") || strings.Contains(art, "@") || strings.Contains(ver, "@") {
			continue
		}
		comps = append(comps, model.CycloneDXComponent{
			Type:    "library",
			Group:   grp,
			Name:    grp + ":" + art,
			Version: ver,
			PURL:    fmt.Sprintf("pkg:maven/%s/%s@%s", grp, art, ver),
			Properties: []model.CycloneDXProperty{
				{Name: "karon:source_dir", Value: sourceDir},
				{Name: "karon:ecosystem", Value: "Maven"},
				{Name: "karon:scanner", Value: "native-maven"},
			},
		})
	}
	return comps
}

func extractJarDeps(jarPath, sourceDir string) []model.CycloneDXComponent {
	r, err := zip.OpenReader(jarPath)
	if err != nil {
		return nil
	}
	defer r.Close()

	var comps []model.CycloneDXComponent
	for _, f := range r.File {
		if strings.HasPrefix(f.Name, "BOOT-INF/lib/") || strings.HasPrefix(f.Name, "WEB-INF/lib/") {
			base := filepath.Base(f.Name)
			if m := reJarFile.FindStringSubmatch(base); len(m) == 3 {
				comps = append(comps, model.CycloneDXComponent{
					Type:    "library",
					Name:    m[1],
					Version: m[2],
					PURL:    fmt.Sprintf("pkg:maven/unknown/%s@%s", m[1], m[2]),
					Properties: []model.CycloneDXProperty{
						{Name: "karon:source_dir", Value: sourceDir},
						{Name: "karon:ecosystem", Value: "Maven"},
						{Name: "karon:scanner", Value: "native-jar"},
					},
				})
			}
		}
	}
	return comps
}

func extractGoMod(gomodPath, sourceDir string) []model.CycloneDXComponent {
	f, err := openSafeReadOnly(gomodPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	var comps []model.CycloneDXComponent
	inRequire := false
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "require") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "require"))
			if strings.HasPrefix(rest, "(") {
				inRequire = true
				continue
			}
		}
		if inRequire && line == ")" {
			inRequire = false
			continue
		}
		if strings.HasPrefix(line, "require ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "require "))
		} else if !inRequire {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.HasPrefix(fields[1], "v") {
			ver := strings.TrimPrefix(fields[1], "v")
			if hasInvalidPURLToken(fields[0]) || hasInvalidPURLToken(ver) || strings.Contains(fields[0], "@") || strings.Contains(ver, "@") {
				continue
			}
			comps = append(comps, model.CycloneDXComponent{
				Type:    "library",
				Name:    fields[0],
				Version: ver,
				PURL:    fmt.Sprintf("pkg:golang/%s@v%s", fields[0], ver),
				Properties: []model.CycloneDXProperty{
					{Name: "karon:source_dir", Value: sourceDir},
					{Name: "karon:ecosystem", Value: "Go"},
					{Name: "karon:scanner", Value: "native-gomod"},
				},
			})
		}
	}
	return comps
}

func extractLinuxOSPackages(distro string) []model.CycloneDXComponent {
	lowDistro := strings.ToLower(strings.TrimSpace(distro))
	// In K8s DaemonSets with host /etc mounted at KARON_HOST_ETC, prefer mounted host package DBs
	// and NEVER fall through to the agent container's own Alpine /lib/apk/db/installed when the host OS isn't Alpine!
	hostEtc := strings.TrimSpace(os.Getenv("KARON_HOST_ETC"))
	if hostEtc != "" {
		if fileExists("/host/var/lib/dpkg/status") {
			return parseDpkgStatus("/host/var/lib/dpkg/status", distro)
		}
		if fileExists("/host/lib/apk/db/installed") {
			return parseApkInstalled("/host/lib/apk/db/installed")
		}
		if lowDistro != "" && lowDistro != "alpine" {
			return nil
		}
	}
	// Debian / Ubuntu dpkg
	if fileExists("/var/lib/dpkg/status") {
		return parseDpkgStatus("/var/lib/dpkg/status", distro)
	}
	// Alpine apk
	if fileExists("/lib/apk/db/installed") {
		return parseApkInstalled("/lib/apk/db/installed")
	}
	// RHEL / Rocky / Fedora / CentOS rpm
	if path, err := exec.LookPath("rpm"); err == nil {
		return parseRpmPackages(path, distro)
	}
	return nil
}

func parseDpkgStatus(path, distro string) []model.CycloneDXComponent {
	f, err := openSafeReadOnly(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	if distro == "" {
		distro = "debian"
	}
	var comps []model.CycloneDXComponent
	var pkg, ver, status string
	flush := func() {
		if pkg != "" && ver != "" && strings.Contains(status, "installed") {
			comps = append(comps, model.CycloneDXComponent{
				Type:    "operating-system",
				Name:    pkg,
				Version: ver,
				PURL:    fmt.Sprintf("pkg:deb/%s/%s@%s", distro, pkg, url.QueryEscape(ver)),
				Properties: []model.CycloneDXProperty{
					{Name: "karon:ecosystem", Value: strings.Title(distro)},
					{Name: "karon:scanner", Value: "native-dpkg"},
				},
			})
		}
		pkg, ver, status = "", "", ""
	}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			flush()
			continue
		}
		switch {
		case strings.HasPrefix(line, "Package: "):
			pkg = strings.TrimSpace(strings.TrimPrefix(line, "Package: "))
		case strings.HasPrefix(line, "Version: "):
			ver = strings.TrimSpace(strings.TrimPrefix(line, "Version: "))
		case strings.HasPrefix(line, "Status: "):
			status = strings.TrimSpace(strings.TrimPrefix(line, "Status: "))
		}
	}
	flush()
	return comps
}

func parseApkInstalled(path string) []model.CycloneDXComponent {
	f, err := openSafeReadOnly(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var comps []model.CycloneDXComponent
	var pkg, ver string
	flush := func() {
		if pkg != "" && ver != "" {
			comps = append(comps, model.CycloneDXComponent{
				Type:    "operating-system",
				Name:    pkg,
				Version: ver,
				PURL:    fmt.Sprintf("pkg:apk/alpine/%s@%s", pkg, ver),
				Properties: []model.CycloneDXProperty{
					{Name: "karon:ecosystem", Value: "Alpine"},
					{Name: "karon:scanner", Value: "native-apk"},
				},
			})
		}
		pkg, ver = "", ""
	}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "P:") {
			pkg = strings.TrimPrefix(line, "P:")
		} else if strings.HasPrefix(line, "V:") {
			ver = strings.TrimPrefix(line, "V:")
		}
	}
	flush()
	return comps
}

func parseRpmPackages(rpmBin, distro string) []model.CycloneDXComponent {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, rpmBin, "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n").Output()
	if err != nil {
		return nil
	}
	if distro == "" {
		distro = "redhat"
	}
	var comps []model.CycloneDXComponent
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), "\t", 2)
		if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
			comps = append(comps, model.CycloneDXComponent{
				Type:    "operating-system",
				Name:    parts[0],
				Version: parts[1],
				PURL:    fmt.Sprintf("pkg:rpm/%s/%s@%s", distro, parts[0], parts[1]),
				Properties: []model.CycloneDXProperty{
					{Name: "karon:ecosystem", Value: "Red Hat"},
					{Name: "karon:scanner", Value: "native-rpm"},
				},
			})
		}
	}
	return comps
}

func hasInvalidPURLToken(s string) bool {
	if s == "" {
		return true
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func isValidNpmPackageName(name string) bool {
	if hasInvalidPURLToken(name) {
		return false
	}
	if strings.HasPrefix(name, "@") {
		parts := strings.SplitN(name, "/", 2)
		if len(parts) != 2 || len(parts[0]) <= 1 || parts[1] == "" {
			return false
		}
		if strings.Contains(parts[0][1:], "@") || strings.Contains(parts[1], "@") || strings.Contains(parts[1], "/") {
			return false
		}
		return true
	}
	return !strings.Contains(name, "@")
}

func npmPURL(name, ver string) string {
	if strings.HasPrefix(name, "@") {
		parts := strings.SplitN(name, "/", 2)
		if len(parts) == 2 {
			scope := strings.ReplaceAll(url.PathEscape(parts[0]), "@", "%40")
			return fmt.Sprintf("pkg:npm/%s/%s@%s", scope, parts[1], ver)
		}
	}
	return fmt.Sprintf("pkg:npm/%s@%s", name, ver)
}

func runtimePURL(rt, ver string) string {
	switch rt {
	case "go":
		return fmt.Sprintf("pkg:golang/stdlib@%s", ver)
	case "nodejs":
		return fmt.Sprintf("pkg:generic/nodejs@%s", ver)
	case "python":
		return fmt.Sprintf("pkg:generic/python@%s", ver)
	case "java":
		return fmt.Sprintf("pkg:generic/openjdk@%s", ver)
	case "kotlin":
		return fmt.Sprintf("pkg:generic/kotlin@%s", ver)
	case "scala":
		return fmt.Sprintf("pkg:generic/scala@%s", ver)
	case "rust":
		return fmt.Sprintf("pkg:generic/rust@%s", ver)
	case "cpp":
		return fmt.Sprintf("pkg:generic/cpp@%s", ver)
	case "c":
		return fmt.Sprintf("pkg:generic/c@%s", ver)
	case "swift":
		return fmt.Sprintf("pkg:generic/swift@%s", ver)
	case "elixir":
		return fmt.Sprintf("pkg:generic/elixir@%s", ver)
	case "cobol":
		return fmt.Sprintf("pkg:generic/cobol@%s", ver)
	default:
		return fmt.Sprintf("pkg:generic/%s@%s", rt, ver)
	}
}

func ecosystemFromPURL(purl string) string {
	switch {
	case strings.HasPrefix(purl, "pkg:npm/"):
		return "npm"
	case strings.HasPrefix(purl, "pkg:maven/"):
		return "Maven"
	case strings.HasPrefix(purl, "pkg:pypi/"):
		return "PyPI"
	case strings.HasPrefix(purl, "pkg:golang/"):
		return "Go"
	case strings.HasPrefix(purl, "pkg:gem/"):
		return "RubyGems"
	case strings.HasPrefix(purl, "pkg:nuget/"):
		return "NuGet"
	case strings.HasPrefix(purl, "pkg:cargo/"):
		return "crates.io"
	case strings.HasPrefix(purl, "pkg:composer/"):
		return "Packagist"
	case strings.HasPrefix(purl, "pkg:conan/"):
		return "Conan"
	case strings.HasPrefix(purl, "pkg:hex/"):
		return "Hex"
	case strings.HasPrefix(purl, "pkg:swift/"):
		return "SwiftURL"
	case strings.HasPrefix(purl, "pkg:deb/"):
		return "Debian"
	case strings.HasPrefix(purl, "pkg:apk/"):
		return "Alpine"
	case strings.HasPrefix(purl, "pkg:rpm/"):
		return "Red Hat"
	default:
		return "other"
	}
}
