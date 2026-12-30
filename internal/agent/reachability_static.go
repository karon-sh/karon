package agent

import (
	"bufio"
	"debug/buildinfo"
	"encoding/json"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

const (
	maxStaticSourceFileBytes int64 = 256 << 10 // 256 KiB cap per source file
	maxStaticFilesPerProcess       = 64        // max source files inspected per process
	maxStaticImportDepth           = 2         // max relative local import traversal depth
)

var (
	reJSRequire       = regexp.MustCompile(`\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)`)
	reJSImportFrom    = regexp.MustCompile(`\b(?:import|export)\b[^;'\"]*?\bfrom\s*['"]([^'"]+)['"]`)
	reJSImportSideEff = regexp.MustCompile(`(?m)^\s*import\s*['"]([^'"]+)['"]`)
	reJSDynamicImport = regexp.MustCompile(`\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)`)

	rePyFromImport = regexp.MustCompile(`^\s*from\s+(\.+[A-Za-z0-9_.]*|[A-Za-z_][A-Za-z0-9_.]*)\s+import\s+(.+)$`)
	rePyImport     = regexp.MustCompile(`^\s*import\s+(.+)$`)
)

var allowedStaticSourceExts = map[string]bool{
	".js":  true,
	".mjs": true,
	".cjs": true,
	".ts":  true,
	".mts": true,
	".cts": true,
	".jsx": true,
	".tsx": true,
	".py":  true,
	".go":  true,
}

var jsResolveExts = []string{".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"}

type staticGraphWalker struct {
	realBase  string
	visited   map[string]bool
	imports   map[string]bool
	fileCount int
}

func newStaticGraphWalker(baseDir string) *staticGraphWalker {
	realBase := ""
	if baseDir != "" {
		if resolved, err := filepath.EvalSymlinks(baseDir); err == nil {
			realBase = filepath.Clean(resolved)
		} else {
			realBase = filepath.Clean(baseDir)
		}
	}
	return &staticGraphWalker{
		realBase: realBase,
		visited:  make(map[string]bool),
		imports:  make(map[string]bool),
	}
}

func (w *staticGraphWalker) canVisitMore() bool {
	return w.fileCount < maxStaticFilesPerProcess
}

func (w *staticGraphWalker) markAndRead(candidate string) (string, []byte, bool) {
	if !w.canVisitMore() || candidate == "" {
		return "", nil, false
	}
	realPath, ok := resolveSafeStaticSourceFile(w.realBase, candidate)
	if !ok || w.visited[realPath] {
		return "", nil, false
	}
	w.visited[realPath] = true
	w.fileCount++
	data, err := readStaticSourceCapped(realPath, maxStaticSourceFileBytes)
	if err != nil {
		return "", nil, false
	}
	return realPath, data, true
}

// CollectStaticImportsForProcesses performs bounded, strictly read-only entrypoint-to-import
// static reachability analysis for Pure-JS/Node.js, Pure-Python, and Go processes.
func CollectStaticImportsForProcesses(procs []model.ProcessInfo) map[string]bool {
	imported := make(map[string]bool)
	for _, p := range procs {
		for k := range CollectStaticImportsForProcess(p) {
			imported[k] = true
		}
	}
	return imported
}

// CollectStaticImportsForProcess analyzes a single process's Entrypoint / ServedDir / Exe
// (strictly read-only, bounded by file size, file count, and depth) and returns normalized
// package/module names reachable from its entrypoint.
func CollectStaticImportsForProcess(p model.ProcessInfo) map[string]bool {
	rt := strings.ToLower(strings.TrimSpace(p.Runtime))
	accessDir := resolveProcessStaticDir(p)
	switch rt {
	case "nodejs", "bun", "deno":
		return collectJSStaticImports(p, accessDir)
	case "python":
		return collectPythonStaticImports(p, accessDir)
	case "go":
		return collectGoStaticImports(p, accessDir)
	default:
		return nil
	}
}

func resolveProcessStaticDir(p model.ProcessInfo) string {
	dir := strings.TrimSpace(p.ServedDir)
	if dir == "" {
		dir = strings.TrimSpace(p.Cwd)
	}
	if dir == "" {
		return ""
	}
	return resolveAccessibleDir(p.PID, dir)
}

// MarkStaticallyImportedSBOMComponents stamps matching CycloneDX components with
// `karon:statically_imported=true` and `karon:reachability_evidence=entrypoint_import_graph`,
// preserving any existing `karon:loaded_in_memory=true` runtime maps annotation.
func MarkStaticallyImportedSBOMComponents(comps []model.CycloneDXComponent, imported map[string]bool) int {
	if len(imported) == 0 || len(comps) == 0 {
		return 0
	}
	marked := 0
	for i := range comps {
		c := &comps[i]
		if isNonLibraryComponentType(c.Type) {
			continue
		}
		if !matchesStaticImport(c, imported) {
			continue
		}
		setComponentProperty(c, "karon:statically_imported", "true")
		setComponentProperty(c, "karon:reachability_evidence", "entrypoint_import_graph")
		marked++
	}
	return marked
}

func isNonLibraryComponentType(compType string) bool {
	switch strings.ToLower(strings.TrimSpace(compType)) {
	case "operating-system", "cryptographic-asset", "machine-learning-model", "platform":
		return true
	default:
		return false
	}
}

func matchesStaticImport(c *model.CycloneDXComponent, imported map[string]bool) bool {
	nameLow := strings.ToLower(strings.TrimSpace(c.Name))
	if nameLow == "" {
		return false
	}
	if imported[nameLow] {
		return true
	}
	if strings.Contains(nameLow, "-") && imported[strings.ReplaceAll(nameLow, "-", "_")] {
		return true
	}
	if strings.Contains(nameLow, "_") && imported[strings.ReplaceAll(nameLow, "_", "-")] {
		return true
	}
	return false
}

func setComponentProperty(c *model.CycloneDXComponent, name, value string) {
	for i := range c.Properties {
		if c.Properties[i].Name == name {
			c.Properties[i].Value = value
			return
		}
	}
	c.Properties = append(c.Properties, model.CycloneDXProperty{Name: name, Value: value})
}

// --- Safety Guards & Cross-Platform Path Helpers ---

func isSecretOrDisallowedFile(path string) bool {
	base := strings.ToLower(crossPlatformBase(path))
	if base == "" {
		return true
	}
	if base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env") {
		return true
	}
	if base == ".npmrc" || base == ".netrc" || base == ".pypirc" || strings.HasPrefix(base, "id_rsa") || strings.HasPrefix(base, "id_ed25519") {
		return true
	}
	if strings.Contains(base, "secret") && !allowedStaticSourceExts[strings.ToLower(filepath.Ext(base))] {
		return true
	}
	ext := strings.ToLower(filepath.Ext(base))
	return !allowedStaticSourceExts[ext]
}

func resolveSafeStaticSourceFile(realBase, candidate string) (string, bool) {
	if candidate == "" || isSecretOrDisallowedFile(candidate) {
		return "", false
	}
	realPath, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", false
	}
	realPath = filepath.Clean(realPath)
	if isSecretOrDisallowedFile(realPath) {
		return "", false
	}
	if realBase != "" && !isPathWithinDir(realBase, realPath) {
		return "", false
	}
	st, err := os.Stat(realPath)
	if err != nil || !st.Mode().IsRegular() {
		return "", false
	}
	return realPath, true
}

func isPathWithinDir(baseDir, targetPath string) bool {
	rel, err := filepath.Rel(baseDir, targetPath)
	if err != nil {
		return false
	}
	relSlash := filepath.ToSlash(rel)
	return relSlash != ".." && !strings.HasPrefix(relSlash, "../")
}

func readStaticSourceCapped(path string, maxBytes int64) ([]byte, error) {
	f, err := openSafeReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxBytes {
		return nil, errFileTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, errFileTooLarge
	}
	return data, nil
}

// resolveEntrypointUnderDir maps a process Entrypoint (including cross-platform Windows paths)
// onto a local filesystem path inside accessDir.
func resolveEntrypointUnderDir(accessDir, servedDir, entrypoint string) string {
	ep := strings.TrimSpace(entrypoint)
	if ep == "" || accessDir == "" {
		return ""
	}
	epSlash := normalizeCrossPlatformSlash(ep)
	if servedDir != "" {
		servedSlash := strings.TrimRight(normalizeCrossPlatformSlash(servedDir), "/")
		if servedSlash != "" && strings.HasPrefix(strings.ToLower(epSlash), strings.ToLower(servedSlash)+"/") {
			rel := epSlash[len(servedSlash)+1:]
			return filepath.Join(accessDir, filepath.FromSlash(rel))
		}
	}
	if filepath.IsAbs(ep) {
		return ep
	}
	// Strip leading drive letter if a Windows-style absolute path is evaluated on Unix
	if len(epSlash) >= 3 && epSlash[1] == ':' && epSlash[2] == '/' {
		return filepath.Join(accessDir, filepath.FromSlash(crossPlatformBase(epSlash)))
	}
	return filepath.Join(accessDir, filepath.FromSlash(epSlash))
}

func normalizeCrossPlatformSlash(p string) string {
	return filepath.ToSlash(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"))
}

// --- Pure-JS / Node.js Static Import Graph ---

func collectJSStaticImports(p model.ProcessInfo, accessDir string) map[string]bool {
	if accessDir == "" {
		return nil
	}
	w := newStaticGraphWalker(accessDir)
	for _, entry := range findJSEntrypoints(p, accessDir) {
		w.walkJSFile(entry, 0)
	}
	return w.imports
}

func findJSEntrypoints(p model.ProcessInfo, accessDir string) []string {
	var candidates []string
	if ep := resolveEntrypointUnderDir(accessDir, p.ServedDir, p.Entrypoint); ep != "" {
		if resolved := resolveJSFileTarget(ep); resolved != "" {
			return []string{resolved}
		}
	}
	if pkgMain := readPackageJSONMain(accessDir); pkgMain != "" {
		if resolved := resolveJSFileTarget(filepath.Join(accessDir, filepath.FromSlash(pkgMain))); resolved != "" {
			return []string{resolved}
		}
	}
	for _, rel := range []string{"index.js", "server.js", "app.js", "main.js", "src/index.js", "src/index.ts", "dist/index.js"} {
		pCandidate := filepath.Join(accessDir, filepath.FromSlash(rel))
		if fileExists(pCandidate) {
			candidates = append(candidates, pCandidate)
			break
		}
	}
	return candidates
}

func readPackageJSONMain(accessDir string) string {
	data, err := readStaticSourceCapped(filepath.Join(accessDir, "package.json"), maxStaticSourceFileBytes)
	if err != nil {
		return ""
	}
	var pkg struct {
		Main   string `json:"main"`
		Module string `json:"module"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return ""
	}
	return firstStr(pkg.Main, pkg.Module)
}

func (w *staticGraphWalker) walkJSFile(path string, depth int) {
	realPath, data, ok := w.markAndRead(path)
	if !ok {
		return
	}
	specs := extractJSImportSpecifiers(string(data))
	dir := filepath.Dir(realPath)
	for _, spec := range specs {
		if strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../") {
			if depth < maxStaticImportDepth && w.canVisitMore() {
				if next := resolveJSFileTarget(filepath.Join(dir, filepath.FromSlash(spec))); next != "" {
					w.walkJSFile(next, depth+1)
				}
			}
			continue
		}
		if pkg := normalizeNpmImportPackage(spec); pkg != "" {
			w.imports[pkg] = true
		}
	}
}

func extractJSImportSpecifiers(src string) []string {
	var specs []string
	seen := make(map[string]bool)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			specs = append(specs, s)
		}
	}
	cleaned := stripJSLineComments(src)
	for _, re := range []*regexp.Regexp{reJSRequire, reJSImportFrom, reJSImportSideEff, reJSDynamicImport} {
		for _, m := range re.FindAllStringSubmatch(cleaned, -1) {
			if len(m) >= 2 {
				add(m[1])
			}
		}
	}
	return specs
}

func stripJSLineComments(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	scanner := bufio.NewScanner(strings.NewReader(src))
	scanner.Buffer(make([]byte, 0, 16*1024), int(maxStaticSourceFileBytes))
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

func resolveJSFileTarget(base string) string {
	if fileExists(base) && !isSecretOrDisallowedFile(base) {
		return base
	}
	for _, ext := range jsResolveExts {
		if cand := base + ext; fileExists(cand) {
			return cand
		}
	}
	for _, ext := range jsResolveExts {
		if cand := filepath.Join(base, "index"+ext); fileExists(cand) {
			return cand
		}
	}
	return ""
}

func normalizeNpmImportPackage(spec string) string {
	s := strings.TrimSpace(spec)
	if s == "" || strings.HasPrefix(s, ".") || strings.HasPrefix(s, "/") ||
		strings.HasPrefix(s, "node:") || strings.Contains(s, "://") {
		return ""
	}
	parts := strings.Split(s, "/")
	if strings.HasPrefix(parts[0], "@") {
		if len(parts) < 2 || parts[1] == "" {
			return ""
		}
		return strings.ToLower(parts[0] + "/" + parts[1])
	}
	return strings.ToLower(parts[0])
}

// --- Pure-Python Static Import Graph ---

func collectPythonStaticImports(p model.ProcessInfo, accessDir string) map[string]bool {
	if accessDir == "" {
		return nil
	}
	w := newStaticGraphWalker(accessDir)
	for _, entry := range findPythonEntrypoints(p, accessDir) {
		w.walkPythonFile(entry, 0)
	}
	return w.imports
}

func findPythonEntrypoints(p model.ProcessInfo, accessDir string) []string {
	ep := strings.TrimSpace(p.Entrypoint)
	if strings.HasPrefix(ep, "-m ") {
		if target := resolvePythonModuleEntrypoint(accessDir, strings.TrimSpace(strings.TrimPrefix(ep, "-m ")), p.Cmdline); target != "" {
			return []string{target}
		}
	} else if ep != "" {
		if cand := resolveEntrypointUnderDir(accessDir, p.ServedDir, ep); cand != "" {
			if fileExists(cand) {
				return []string{cand}
			}
			if pyMod := resolvePythonLocalModule(accessDir, ep); pyMod != "" {
				return []string{pyMod}
			}
		}
	}
	for _, rel := range []string{"app.py", "main.py", "server.py", "wsgi.py", "asgi.py", "manage.py"} {
		cand := filepath.Join(accessDir, rel)
		if fileExists(cand) {
			return []string{cand}
		}
	}
	return nil
}

func resolvePythonModuleEntrypoint(accessDir, mod, cmdline string) string {
	// Check ASGI/WSGI target in cmdline (e.g. `uvicorn app.main:app` or `gunicorn api.wsgi:application`)
	for _, tok := range strings.Fields(cmdline) {
		if strings.HasPrefix(tok, "-") || !strings.Contains(tok, ":") {
			continue
		}
		modPart, _, _ := strings.Cut(tok, ":")
		if p := resolvePythonLocalModule(accessDir, modPart); p != "" {
			return p
		}
	}
	return resolvePythonLocalModule(accessDir, mod)
}

func (w *staticGraphWalker) walkPythonFile(path string, depth int) {
	realPath, data, ok := w.markAndRead(path)
	if !ok {
		return
	}
	curDir := filepath.Dir(realPath)
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 0, 16*1024), int(maxStaticSourceFileBytes))
	for scanner.Scan() {
		line := stripPythonComment(scanner.Text())
		if strings.TrimSpace(line) == "" {
			continue
		}
		w.processPythonImportLine(line, curDir, depth)
	}
}

func stripPythonComment(line string) string {
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		return line[:idx]
	}
	return line
}

func (w *staticGraphWalker) processPythonImportLine(line, curDir string, depth int) {
	if m := rePyFromImport.FindStringSubmatch(line); len(m) == 3 {
		mod := strings.TrimSpace(m[1])
		names := strings.TrimSpace(m[2])
		if strings.HasPrefix(mod, ".") {
			if depth < maxStaticImportDepth && w.canVisitMore() {
				w.followPythonRelativeFrom(curDir, mod, names, depth+1)
			}
			return
		}
		if depth < maxStaticImportDepth && w.canVisitMore() {
			if local := resolvePythonLocalModule(w.realBase, mod); local != "" {
				w.walkPythonFile(local, depth+1)
				return
			}
		}
		recordPythonPackage(w.imports, mod)
		return
	}
	if m := rePyImport.FindStringSubmatch(line); len(m) == 2 {
		for _, item := range strings.Split(m[1], ",") {
			fields := strings.Fields(strings.TrimSpace(item))
			if len(fields) == 0 {
				continue
			}
			mod := fields[0]
			if depth < maxStaticImportDepth && w.canVisitMore() {
				if local := resolvePythonLocalModule(w.realBase, mod); local != "" {
					w.walkPythonFile(local, depth+1)
					continue
				}
			}
			recordPythonPackage(w.imports, mod)
		}
	}
}

func (w *staticGraphWalker) followPythonRelativeFrom(curDir, relMod, names string, nextDepth int) {
	dots := 0
	for dots < len(relMod) && relMod[dots] == '.' {
		dots++
	}
	targetDir := curDir
	for i := 1; i < dots; i++ {
		targetDir = filepath.Dir(targetDir)
	}
	rest := strings.TrimSpace(relMod[dots:])
	if rest != "" {
		if local := resolvePythonLocalModule(targetDir, rest); local != "" {
			w.walkPythonFile(local, nextDepth)
		}
		return
	}
	// `from . import helper, subpkg`
	cleaned := strings.Trim(names, "()")
	for _, item := range strings.Split(cleaned, ",") {
		fields := strings.Fields(strings.TrimSpace(item))
		if len(fields) == 0 {
			continue
		}
		if local := resolvePythonLocalModule(targetDir, fields[0]); local != "" {
			w.walkPythonFile(local, nextDepth)
		}
	}
}

func resolvePythonLocalModule(baseDir, dotted string) string {
	clean := strings.Trim(strings.TrimSpace(dotted), ".")
	if baseDir == "" || clean == "" || strings.Contains(clean, "/") || strings.Contains(clean, "\\") {
		return ""
	}
	relPath := filepath.Join(strings.Split(clean, ".")...)
	if cand := filepath.Join(baseDir, relPath+".py"); fileExists(cand) {
		return cand
	}
	if cand := filepath.Join(baseDir, relPath, "__init__.py"); fileExists(cand) {
		return cand
	}
	return ""
}

func recordPythonPackage(dst map[string]bool, dotted string) {
	top, _, _ := strings.Cut(strings.TrimSpace(dotted), ".")
	top = strings.ToLower(strings.TrimSpace(top))
	if top == "" {
		return
	}
	dst[top] = true
	if strings.Contains(top, "_") {
		dst[strings.ReplaceAll(top, "_", "-")] = true
	}
}

// --- Go Static Reachability (debug/buildinfo + local .go imports) ---

func collectGoStaticImports(p model.ProcessInfo, accessDir string) map[string]bool {
	imported := make(map[string]bool)
	recordGoBinaryBuildInfoImports(p, imported)
	if accessDir != "" {
		collectGoSourceDirImports(accessDir, imported)
	}
	return imported
}

func recordGoBinaryBuildInfoImports(p model.ProcessInfo, imported map[string]bool) {
	exeCandidates := []string{}
	if p.Exe != "" {
		exeCandidates = append(exeCandidates, p.Exe)
	}
	if runtime.GOOS == "linux" && p.PID > 0 {
		exeCandidates = append(exeCandidates, filepath.Join("/proc", itoaInt32(p.PID), "exe"))
	}
	for _, exe := range exeCandidates {
		bi, err := buildinfo.ReadFile(exe)
		if err != nil {
			continue
		}
		for _, dep := range bi.Deps {
			if dep.Path != "" {
				imported[strings.ToLower(dep.Path)] = true
			}
			if dep.Replace != nil && dep.Replace.Path != "" {
				imported[strings.ToLower(dep.Replace.Path)] = true
			}
		}
		return
	}
}

func itoaInt32(v int32) string {
	return strings.TrimSpace(string(appendInt(nil, int64(v))))
}

func appendInt(dst []byte, v int64) []byte {
	if v == 0 {
		return append(dst, '0')
	}
	if v < 0 {
		dst = append(dst, '-')
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return append(dst, buf[i:]...)
}

func collectGoSourceDirImports(accessDir string, imported map[string]bool) {
	w := newStaticGraphWalker(accessDir)
	w.walkGoDir(accessDir, 0)
	for k := range w.imports {
		imported[k] = true
	}
}

func (w *staticGraphWalker) walkGoDir(dir string, depth int) {
	if depth > maxStaticImportDepth || !w.canVisitMore() {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if !w.canVisitMore() {
			return
		}
		name := ent.Name()
		if ent.IsDir() {
			if isSkippedGoWalkDir(name) || depth >= maxStaticImportDepth {
				continue
			}
			w.walkGoDir(filepath.Join(dir, name), depth+1)
			continue
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		w.parseGoFileImports(filepath.Join(dir, name))
	}
}

func isSkippedGoWalkDir(name string) bool {
	return name == "" || strings.HasPrefix(name, ".") || name == "vendor" || name == "node_modules" || name == "testdata"
}

func (w *staticGraphWalker) parseGoFileImports(path string) {
	realPath, data, ok := w.markAndRead(path)
	if !ok {
		return
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, realPath, data, parser.ImportsOnly)
	if err != nil {
		return
	}
	for _, spec := range file.Imports {
		impPath := strings.Trim(spec.Path.Value, `"`)
		recordGoImportPath(w.imports, impPath)
	}
}

func recordGoImportPath(dst map[string]bool, impPath string) {
	impPath = strings.TrimSpace(impPath)
	if impPath == "" {
		return
	}
	parts := strings.Split(impPath, "/")
	// External Go modules have a domain dot in the first path segment (excludes Go stdlib).
	if len(parts) < 2 || !strings.Contains(parts[0], ".") {
		return
	}
	for n := len(parts); n >= 2; n-- {
		dst[strings.ToLower(strings.Join(parts[:n], "/"))] = true
	}
}
