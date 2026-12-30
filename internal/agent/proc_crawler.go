package agent

import (
	"archive/zip"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/karon-sh/karon/internal/model"
	gnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"
)

var (
	reSemver        = regexp.MustCompile(`(\d+\.\d+(?:\.\d+)?(?:[-+_][A-Za-z0-9.]+)?)`)
	reJavaVer       = regexp.MustCompile(`version "([^"]+)"`)
	reKotlinJar     = regexp.MustCompile(`kotlin-stdlib(?:-jdk\d+)?-([0-9]+\.[0-9]+(?:\.[0-9]+)?)\.jar`)
	reSpringBootJar = regexp.MustCompile(`spring-boot-([0-9]+\.[0-9]+(?:\.[0-9]+)?)\.jar`)
)

// ProcessCrawler inspects running processes to discover runtimes, versions, and served directories.
type ProcessCrawler struct {
	cfg          *Config
	k8sMapper    *K8sPodMapper
	versionCache map[string]versionResult
	goInfoCache  map[string]*buildinfo.BuildInfo
	cobolCache   map[string]*cobolDetectResult
}

type versionResult struct {
	version string
	detail  string
}

func NewProcessCrawler(cfg *Config) *ProcessCrawler {
	return &ProcessCrawler{
		cfg:          cfg,
		k8sMapper:    NewInClusterK8sPodMapper(),
		versionCache: make(map[string]versionResult),
		goInfoCache:  make(map[string]*buildinfo.BuildInfo),
		cobolCache:   make(map[string]*cobolDetectResult),
	}
}

const maxCrawlerCacheEntries = 512

// ResetCaches clears binary version and Go buildinfo caches to bound memory over multi-month daemon runs.
func (c *ProcessCrawler) ResetCaches() {
	c.versionCache = make(map[string]versionResult)
	c.goInfoCache = make(map[string]*buildinfo.BuildInfo)
	c.cobolCache = make(map[string]*cobolDetectResult)
}

func (c *ProcessCrawler) boundCaches() {
	if len(c.versionCache) > maxCrawlerCacheEntries {
		c.versionCache = make(map[string]versionResult)
	}
	if len(c.goInfoCache) > maxCrawlerCacheEntries {
		c.goInfoCache = make(map[string]*buildinfo.BuildInfo)
	}
	if len(c.cobolCache) > maxCrawlerCacheEntries {
		c.cobolCache = make(map[string]*cobolDetectResult)
	}
}

// Crawl discovers all running application runtimes and services on the host.
func (c *ProcessCrawler) Crawl() ([]model.ProcessInfo, error) {
	c.boundCaches()
	c.refreshK8sMapper()
	procs, err := process.Processes()
	if err != nil {
		return nil, err
	}

	portMap := collectListeningPorts()
	selfPID := int32(os.Getpid())

	var results []model.ProcessInfo
	for _, p := range procs {
		if info := c.inspectRunningProcess(p, selfPID, portMap); info != nil {
			results = append(results, *info)
		}
	}

	c.mergeConntrackOutbound(results)
	results = c.appendK8sControlPlane(results)
	return results, nil
}

func (c *ProcessCrawler) refreshK8sMapper() {
	if c.k8sMapper == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = c.k8sMapper.Refresh(ctx)
}

func (c *ProcessCrawler) inspectRunningProcess(p *process.Process, selfPID int32, portMap map[int32]pidPortBinding) *model.ProcessInfo {
	if p.Pid == selfPID {
		return nil
	}
	name, err := p.Name()
	if err != nil || name == "" {
		return nil
	}

	exe, _ := p.Exe()
	args, _ := p.CmdlineSlice()
	cmdline := strings.Join(args, " ")
	if cmdline == "" {
		cmdline, _ = p.Cmdline()
	}
	cwd, _ := p.Cwd()

	if c.isExcluded(exe, cwd, cmdline) {
		return nil
	}

	info := c.classifyProcess(p.Pid, name, exe, args, cmdline, cwd)
	if info == nil {
		return nil
	}

	c.enrichProcessRuntimeMetadata(p, info, cmdline, cwd, portMap)
	return info
}

func (c *ProcessCrawler) enrichProcessRuntimeMetadata(p *process.Process, info *model.ProcessInfo, cmdline, cwd string, portMap map[int32]pidPortBinding) {
	var envs []string
	if envList, err := p.Environ(); err == nil {
		envs = envList
	}
	if info.RuntimeVersion == "" && len(envs) > 0 {
		applyEnvVersionFallback(info, envs)
	}

	populateProcessStats(p, info)
	applyProcessPortBindings(info, portMap[p.Pid])

	if _, secretCount := RedactCmdlineWithCount(cmdline); secretCount > 0 {
		info.RedactedSecrets = secretCount
	}
	if info.ServedDir == "" && cwd != "" {
		info.ServedDir = cwd
	}
	DetectProcessProvenance(info, c.goInfoCache[info.Exe], envs)

	appName, matched := c.cfg.ResolveAppMapping(info.ServedDir, info.Cmdline)
	info.AppName = appName
	if c.k8sMapper != nil {
		c.applyK8sProcessMetadata(p.Pid, info, &matched)
	}
	if len(c.cfg.AppMappings) > 0 && !matched {
		info.IsUnmapped = true
	}
	info.ArtifactModifiedAt = detectArtifactModTime(info.ServedDir, info.Entrypoint, info.Exe)
}

func populateProcessStats(p *process.Process, info *model.ProcessInfo) {
	if ppid, err := p.Ppid(); err == nil {
		info.PPID = ppid
	}
	if user, err := p.Username(); err == nil {
		info.User = user
	}
	if memInfo, err := p.MemoryInfo(); err == nil && memInfo != nil {
		info.MemoryRSSMB = float64(memInfo.RSS) / (1024 * 1024)
	}
	if ct, err := p.CreateTime(); err == nil && ct > 0 {
		info.StartedAt = time.UnixMilli(ct).UTC()
	}
}

func applyProcessPortBindings(info *model.ProcessInfo, pb pidPortBinding) {
	if len(pb.ports) > 0 {
		info.ListeningPorts = pb.ports
		info.ListeningBindings = pb.bindings
		info.Exposure = pb.exposure
	}
	if len(pb.outbound) > 0 {
		info.OutboundConns = pb.outbound
	}
	if info.Exposure == "" {
		if len(info.ListeningPorts) > 0 {
			info.Exposure = "network"
		} else {
			info.Exposure = "none"
		}
	}
}

func (c *ProcessCrawler) applyK8sProcessMetadata(pid int32, info *model.ProcessInfo, matched *bool) {
	if podMeta, ok := c.k8sMapper.LookupPID(pid); ok {
		if !*matched && podMeta.AppName != "" {
			info.AppName = podMeta.AppName
			*matched = true
		}
		if info.ImageRef == "" && podMeta.ImageRef != "" {
			info.ImageRef = podMeta.ImageRef
		}
		if info.ImageSpec == "" && podMeta.ImageSpec != "" {
			info.ImageSpec = podMeta.ImageSpec
		}
		if info.ImageSigned == nil && podMeta.ImageSigned != nil {
			signed := *podMeta.ImageSigned
			info.ImageSigned = &signed
		}
		if info.Framework == "" {
			info.Framework = detectK8sAddonFramework(podMeta.AppName, podMeta.PodName)
		}
	}
	for i := range info.OutboundConns {
		if info.OutboundConns[i].RemoteHost == "" {
			if targetHost, ok := c.k8sMapper.ResolveTargetIP(info.OutboundConns[i].RemoteIP); ok {
				info.OutboundConns[i].RemoteHost = targetHost
			}
		}
	}
}

func detectK8sAddonFramework(appName, podName string) string {
	lowPodApp := strings.ToLower(appName + " " + podName)
	switch {
	case strings.Contains(lowPodApp, "ingress-nginx"):
		return "ingress-nginx"
	case strings.Contains(lowPodApp, "coredns"):
		return "CoreDNS"
	case strings.Contains(lowPodApp, "cert-manager"):
		return "cert-manager"
	default:
		return ""
	}
}

func (c *ProcessCrawler) mergeConntrackOutbound(results []model.ProcessInfo) {
	if !c.cfg.Scan.NetConntrack || len(results) == 0 {
		return
	}
	ctConns := CollectConntrackOutbound(collectLocalInterfaceIPs())
	if len(ctConns) == 0 {
		return
	}
	existing := make(map[string]bool)
	for _, proc := range results {
		for _, oc := range proc.OutboundConns {
			existing[fmt.Sprintf("%s:%d", oc.RemoteIP, oc.RemotePort)] = true
		}
	}
	for _, oc := range ctConns {
		k := fmt.Sprintf("%s:%d", oc.RemoteIP, oc.RemotePort)
		if existing[k] {
			continue
		}
		if c.k8sMapper != nil && oc.RemoteHost == "" {
			if targetHost, ok := c.k8sMapper.ResolveTargetIP(oc.RemoteIP); ok {
				oc.RemoteHost = targetHost
			}
		}
		existing[k] = true
		if len(results[0].OutboundConns) < 40 {
			results[0].OutboundConns = append(results[0].OutboundConns, oc)
		}
	}
}

func (c *ProcessCrawler) appendK8sControlPlane(results []model.ProcessInfo) []model.ProcessInfo {
	if c.k8sMapper == nil {
		return results
	}
	k8sVer := c.k8sMapper.ServerVersion()
	if k8sVer == "" {
		return results
	}
	return append(results, model.ProcessInfo{
		PID:            0,
		Name:           "kube-apiserver",
		AppName:        "kubernetes-control-plane",
		Runtime:        "kubernetes",
		RuntimeVersion: k8sVer,
		RuntimeDetail:  "Kubernetes Control Plane v" + k8sVer,
		Framework:      "Kubernetes Control Plane",
		Exposure:       "network",
	})
}

func collectLocalInterfaceIPs() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var ips []string
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil && !ipNet.IP.IsLoopback() {
			ips = append(ips, ipNet.IP.String())
		}
	}
	return ips
}

// detectArtifactModTime determines when the served application artifact (JAR, package manifest, binary, or folder)
// was last modified on disk to help identify legacy software deployed ages ago.
func detectArtifactModTime(servedDir, entrypoint, exe string) time.Time {
	candidates := []string{}
	if servedDir != "" && entrypoint != "" && !strings.HasPrefix(entrypoint, "-") {
		if filepath.IsAbs(entrypoint) {
			candidates = append(candidates, entrypoint)
		} else {
			candidates = append(candidates, filepath.Join(servedDir, entrypoint))
		}
	}
	if servedDir != "" {
		for _, marker := range []string{
			"package.json", "requirements.txt", "pyproject.toml", "pom.xml",
			"build.gradle", "build.gradle.kts", "go.mod", "Cargo.toml", "Cargo.lock",
			"Gemfile", "composer.json", "CMakeLists.txt", "conan.lock", "vcpkg.json",
			"mix.exs", "Package.swift",
		} {
			candidates = append(candidates, filepath.Join(servedDir, marker))
		}
	}
	if exe != "" {
		candidates = append(candidates, exe)
	}
	if servedDir != "" {
		candidates = append(candidates, servedDir)
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil {
			return st.ModTime().UTC()
		}
	}
	return time.Time{}
}

func (c *ProcessCrawler) isExcluded(exe, cwd, cmdline string) bool {
	for _, ex := range c.cfg.Scan.ExcludePaths {
		if ex == "" {
			continue
		}
		if strings.HasPrefix(exe, ex) || strings.HasPrefix(cwd, ex) || strings.Contains(cmdline, ex) {
			return true
		}
	}
	return false
}

type simpleServiceSpec struct {
	runtime    string
	versionArg string
	framework  string
	webServer  string
}

var simpleServiceSpecs = map[string]simpleServiceSpec{
	"nginx":        {runtime: "nginx", versionArg: "-v", webServer: "nginx"},
	"httpd":        {runtime: "apache", versionArg: "-v", webServer: "apache"},
	"apache2":      {runtime: "apache", versionArg: "-v", webServer: "apache"},
	"postgres":     {runtime: "postgres", versionArg: "--version"},
	"postgresql":   {runtime: "postgres", versionArg: "--version"},
	"redis-server": {runtime: "redis", versionArg: "--version"},
	"mysqld":       {runtime: "mysql", versionArg: "--version"},
	"mariadbd":     {runtime: "mariadb", versionArg: "--version"},
	"mongod":       {runtime: "mongodb", versionArg: "--version"},
	"envoy":        {runtime: "envoy", versionArg: "--version"},
	"haproxy":      {runtime: "haproxy", versionArg: "-v"},
	"sqlservr":     {runtime: "mssql", versionArg: "-v", framework: "Microsoft SQL Server"},
}

var cobolRunnerNames = map[string]bool{
	"cobcrun":  true,
	"cobrun":   true,
	"cobrun_t": true,
	"rts64":    true,
	"rts32":    true,
	"casstart": true,
	"cassi":    true,
}

func (c *ProcessCrawler) classifyProcess(pid int32, name, exe string, args []string, cmdline, cwd string) *model.ProcessInfo {
	baseName := strings.TrimSuffix(strings.ToLower(name), ".exe")
	exeBase := strings.TrimSuffix(strings.ToLower(filepath.Base(exe)), ".exe")
	if exeBase == "." || exeBase == "/" || exeBase == `\` {
		exeBase = baseName
	}

	pi := &model.ProcessInfo{
		PID:     pid,
		Name:    name,
		Exe:     exe,
		Cmdline: truncate(RedactCmdline(cmdline), 1024),
		Cwd:     cwd,
	}

	if c.classifyManagedRuntime(pi, exeBase, baseName, exe, cmdline, args) {
		return pi
	}
	if c.classifyServiceOrInfra(pi, exeBase, baseName, name, cmdline, cwd, args) {
		return pi
	}
	if c.classifyCompiledBinary(pi, pid, exe, cwd) {
		return pi
	}
	if c.cfg.Scan.IncludeAllProcs {
		pi.Runtime = "native"
		pi.ServedDir = cwd
		return pi
	}
	return nil
}

func (c *ProcessCrawler) classifyManagedRuntime(pi *model.ProcessInfo, exeBase, baseName, exe, cmdline string, args []string) bool {
	if isJVMProcess(exeBase, baseName, exe) {
		c.inspectJVM(pi, args)
		return true
	}
	if rt := matchJSRuntime(exeBase, baseName); rt != "" {
		c.inspectNode(pi, rt, args)
		return true
	}
	// Checked before Python so vLLM/LiteLLM/ChromaDB are elevated first.
	if c.classifyAIRuntime(pi, exeBase, baseName, cmdline, args) {
		return true
	}
	if isPythonProcess(exeBase, baseName) {
		c.inspectPython(pi, args)
		return true
	}
	if exeBase == "dotnet" || baseName == "dotnet" {
		c.inspectDotnet(pi, args)
		return true
	}
	if exeBase == "w3wp" || baseName == "w3wp" {
		c.inspectIISWorker(pi, args, "")
		return true
	}
	if strings.HasPrefix(exeBase, "ruby") || baseName == "ruby" || exeBase == "puma" {
		c.inspectRuby(pi, args)
		return true
	}
	if strings.HasPrefix(exeBase, "php") || strings.HasPrefix(baseName, "php") {
		c.inspectPHP(pi, args)
		return true
	}
	return false
}

func isJVMProcess(exeBase, baseName, exe string) bool {
	return exeBase == "java" || baseName == "java" || strings.HasSuffix(strings.ToLower(exe), "/bin/java")
}

func matchJSRuntime(exeBase, baseName string) string {
	switch {
	case exeBase == "node" || exeBase == "nodejs" || baseName == "node" ||
		exeBase == "tsx" || baseName == "tsx" || exeBase == "ts-node" || baseName == "ts-node":
		return "nodejs"
	case exeBase == "bun" || baseName == "bun":
		return "bun"
	case exeBase == "deno" || baseName == "deno":
		return "deno"
	default:
		return ""
	}
}

func isPythonProcess(exeBase, baseName string) bool {
	return strings.HasPrefix(exeBase, "python") || strings.HasPrefix(baseName, "python") ||
		exeBase == "uvicorn" || exeBase == "gunicorn" || exeBase == "celery"
}

func (c *ProcessCrawler) classifyServiceOrInfra(pi *model.ProcessInfo, exeBase, baseName, name, cmdline, cwd string, args []string) bool {
	if (exeBase == "openresty" || exeBase == "nginx" || baseName == "openresty") && strings.Contains(strings.ToLower(cmdline), "kong") {
		c.classifyNativeBackendInfra(pi, exeBase, baseName, cmdline, args)
		return true
	}
	if spec, ok := lookupSimpleService(exeBase, baseName); ok {
		c.inspectSimpleService(pi, spec.runtime, spec.versionArg, args)
		if spec.webServer != "" {
			if root := detectWebServerRoot(spec.webServer, args); root != "" {
				pi.ServedDir = root
			}
		}
		if spec.framework != "" {
			pi.Framework = spec.framework
		}
		return true
	}
	if exeBase == "tnslsnr" || strings.HasPrefix(baseName, "ora_pmon_") {
		pi.Runtime = "oracle-db"
		pi.Framework = "Oracle Database"
		pi.Entrypoint = name
		pi.ServedDir = cwd
		return true
	}
	if isBeamOrElixir(exeBase, baseName) {
		if (exeBase == "beam.smp" || baseName == "beam.smp") && strings.Contains(strings.ToLower(cmdline), "rabbit") {
			inspectRabbitMQ(pi, args, cmdline)
			return true
		}
		c.inspectElixir(pi, args)
		return true
	}
	if c.classifyNativeBackendInfra(pi, exeBase, baseName, cmdline, args) {
		return true
	}
	if cobolRunnerNames[exeBase] || baseName == "cobcrun" {
		c.inspectCobolRunner(pi, exeBase, args)
		return true
	}
	return false
}

func lookupSimpleService(exeBase, baseName string) (simpleServiceSpec, bool) {
	if exeBase == "mysqld" && baseName == "mariadbd" {
		return simpleServiceSpecs["mariadbd"], true
	}
	if spec, ok := simpleServiceSpecs[exeBase]; ok {
		return spec, true
	}
	switch baseName {
	case "nginx", "httpd", "apache2", "postgres", "redis-server", "sqlservr":
		return simpleServiceSpecs[baseName], true
	}
	return simpleServiceSpec{}, false
}

func isBeamOrElixir(exeBase, baseName string) bool {
	return exeBase == "beam.smp" || baseName == "beam.smp" ||
		exeBase == "elixir" || baseName == "elixir" || exeBase == "iex"
}

func (c *ProcessCrawler) classifyCompiledBinary(pi *model.ProcessInfo, pid int32, exe, cwd string) bool {
	if exe == "" || isSystemNoiseBinary(exe) {
		return false
	}
	inspectExe := resolveInspectableExe(pid, exe)
	if bi := c.readGoBuildInfo(inspectExe); bi != nil {
		c.inspectGoBinary(pi, bi)
		return true
	}
	if det := c.detectCompiledRust(inspectExe, cwd); det != nil {
		applyCompiledBinaryDetection(pi, exe, det)
		return true
	}
	if det := c.detectCompiledSwift(inspectExe, cwd); det != nil {
		applyCompiledBinaryDetection(pi, exe, det)
		return true
	}
	if det := c.detectCompiledCobol(pid, exe); det != nil && det.matched {
		c.inspectCompiledCobol(pi, det)
		return true
	}
	if det := c.detectCompiledCCPP(inspectExe, cwd); det != nil {
		applyCompiledBinaryDetection(pi, exe, det)
		return true
	}
	return false
}

func resolveInspectableExe(pid int32, exe string) string {
	if runtime.GOOS == "linux" && pid > 0 && !fileExists(exe) {
		procExe := fmt.Sprintf("/proc/%d/exe", pid)
		if fileExists(procExe) {
			return procExe
		}
	}
	return exe
}

func applyCompiledBinaryDetection(pi *model.ProcessInfo, exe string, det *nativeLangDetectResult) {
	pi.Runtime = det.runtime
	pi.RuntimeVersion = det.version
	pi.RuntimeDetail = det.detail
	pi.Framework = det.framework
	pi.ServedDir = det.servedDir
	pi.Entrypoint = filepath.Base(exe)
}

func (c *ProcessCrawler) inspectJVM(pi *model.ProcessInfo, args []string) {
	pi.Runtime = "java"
	vr := c.execVersion(pi.Exe, "-version")
	pi.RuntimeVersion = vr.version
	pi.RuntimeDetail = vr.detail

	jarPath, classpath, catalinaBase, mainClass := parseJVMArgs(pi, args)
	if mainClass != "" && pi.Entrypoint == "" {
		pi.Entrypoint = mainClass
	}
	// Elevate JVM-hosted enterprise brokers, datastores & platform services into first-class runtimes.
	if detectJVMBackendService(pi, args, classpath, mainClass, jarPath) {
		return
	}
	applyTomcatServedDir(pi, catalinaBase)
	applyJVMJarMetadata(pi, jarPath)
	applyJVMClasspathLanguage(pi, classpath)
	if pi.ServedDir == "" {
		pi.ServedDir = resolveJVMServedDir(pi.Cwd, classpath)
	}
}

func parseJVMArgs(pi *model.ProcessInfo, args []string) (jarPath, classpath, catalinaBase, mainClass string) {
	for i := 1; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-jar" && i+1 < len(args):
			jarPath = resolvePath(pi.Cwd, args[i+1])
			pi.Entrypoint = filepath.Base(jarPath)
			pi.ServedDir = filepath.Dir(jarPath)
			i++
		case (arg == "-cp" || arg == "-classpath") && i+1 < len(args):
			classpath = args[i+1]
			i++
		case strings.HasPrefix(arg, "-Dcatalina.base="):
			catalinaBase = strings.TrimPrefix(arg, "-Dcatalina.base=")
		case strings.HasPrefix(arg, "-Dspring."):
			if pi.Framework == "" {
				pi.Framework = "Spring Boot"
			}
		case strings.Contains(arg, "kafka.Kafka"):
			pi.Framework = "Apache Kafka"
		case strings.Contains(strings.ToLower(arg), "activemq"):
			pi.Framework = "Apache ActiveMQ"
		case !strings.HasPrefix(arg, "-") && jarPath == "" && mainClass == "":
			mainClass = arg
		}
	}
	return jarPath, classpath, catalinaBase, mainClass
}

func applyTomcatServedDir(pi *model.ProcessInfo, catalinaBase string) {
	if catalinaBase == "" {
		return
	}
	pi.Framework = "Apache Tomcat"
	webapps := filepath.Join(catalinaBase, "webapps")
	if dirExists(webapps) {
		pi.ServedDir = webapps
		return
	}
	pi.ServedDir = catalinaBase
}

func applyJVMJarMetadata(pi *model.ProcessInfo, jarPath string) {
	if jarPath == "" || !fileExists(jarPath) {
		return
	}
	jvmLang, langVer, framework := inspectJarMetadata(jarPath)
	if jvmLang == "kotlin" && langVer != "" {
		pi.Runtime = "kotlin"
		pi.RuntimeDetail = "Kotlin " + langVer + " on JVM " + pi.RuntimeVersion
	} else if jvmLang == "scala" && langVer != "" {
		pi.Runtime = "scala"
		pi.RuntimeDetail = "Scala " + langVer + " on JVM " + pi.RuntimeVersion
	}
	if framework != "" {
		pi.Framework = framework
	}
}

func applyJVMClasspathLanguage(pi *model.ProcessInfo, classpath string) {
	if pi.Runtime != "java" || classpath == "" {
		return
	}
	lowCP := strings.ToLower(classpath)
	if strings.Contains(lowCP, "kotlin") {
		pi.Runtime = "kotlin"
		if m := reKotlinJar.FindStringSubmatch(classpath); len(m) == 2 {
			pi.RuntimeDetail = "Kotlin " + m[1] + " on JVM " + pi.RuntimeVersion
		}
		return
	}
	if strings.Contains(lowCP, "scala-library") || strings.Contains(lowCP, "scala3-library") {
		pi.Runtime = "scala"
		if m := reScalaJar.FindStringSubmatch(classpath); len(m) == 2 {
			pi.RuntimeDetail = "Scala " + m[1] + " on JVM " + pi.RuntimeVersion
		}
	}
}

func resolveJVMServedDir(cwd, classpath string) string {
	if classpath != "" {
		for _, entry := range strings.Split(classpath, string(os.PathListSeparator)) {
			abs := resolvePath(cwd, entry)
			if dirExists(abs) {
				return abs
			}
			if fileExists(abs) {
				return filepath.Dir(abs)
			}
		}
	}
	return cwd
}

type jarFrameworkMatch struct {
	needle    string
	prefix    bool
	framework string
}

var jarFrameworkMatches = []jarFrameworkMatch{
	{needle: "BOOT-INF/", prefix: true, framework: "Spring Boot"},
	{needle: "quarkus", framework: "Quarkus"},
	{needle: "micronaut", framework: "Micronaut"},
	{needle: "ktor", framework: "Ktor"},
	{needle: "akka-actor", framework: "Akka / Pekko"},
	{needle: "pekko-actor", framework: "Akka / Pekko"},
	{needle: "play-server", framework: "Play Framework"},
	{needle: "zio_", framework: "ZIO"},
}

func inspectJarMetadata(jarPath string) (jvmLang string, langVer string, framework string) {
	r, err := zip.OpenReader(jarPath)
	if err != nil {
		return "", "", ""
	}
	defer r.Close()

	for _, f := range r.File {
		name := f.Name
		if jvmLang == "" || langVer == "detected" {
			jvmLang, langVer = detectJarJVMLang(name, jvmLang, langVer)
		}
		if framework == "" || framework == "Spring Boot" {
			framework = detectJarFramework(name, framework)
		}
		if jvmLang != "" && langVer != "detected" && framework != "" && framework != "Spring Boot" {
			break
		}
	}
	return jvmLang, langVer, framework
}

func detectJarJVMLang(name, curLang, curVer string) (string, string) {
	if m := reKotlinJar.FindStringSubmatch(name); len(m) == 2 {
		return "kotlin", m[1]
	}
	if m := reScalaJar.FindStringSubmatch(name); len(m) == 2 {
		return "scala", m[1]
	}
	if curLang != "" {
		return curLang, curVer
	}
	if strings.Contains(name, "kotlin/KotlinVersion.class") {
		return "kotlin", "detected"
	}
	if strings.Contains(name, "scala/Predef.class") {
		return "scala", "detected"
	}
	return curLang, curVer
}

func detectJarFramework(name, curFramework string) string {
	if m := reSpringBootJar.FindStringSubmatch(name); len(m) == 2 {
		return "Spring Boot " + m[1]
	}
	if curFramework != "" {
		return curFramework
	}
	for _, rule := range jarFrameworkMatches {
		if rule.prefix {
			if strings.HasPrefix(name, rule.needle) {
				return rule.framework
			}
			continue
		}
		if strings.Contains(name, rule.needle) {
			return rule.framework
		}
	}
	return curFramework
}

func (c *ProcessCrawler) inspectNode(pi *model.ProcessInfo, runtimeName string, args []string) {
	pi.Runtime = runtimeName
	vr := c.execVersion(pi.Exe, "--version")
	pi.RuntimeVersion = strings.TrimPrefix(vr.version, "v")
	pi.RuntimeDetail = vr.detail

	// Find script entrypoint argument
	var scriptPath string
	skipNext := false
	for i := 1; i < len(args); i++ {
		arg := args[i]
		if skipNext {
			skipNext = false
			continue
		}
		if arg == "-e" || arg == "--eval" || arg == "-r" || arg == "--require" || arg == "--import" || arg == "--loader" {
			skipNext = true
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		scriptPath = resolvePath(pi.Cwd, arg)
		pi.Entrypoint = arg
		break
	}

	// Walk up from script path (or cwd) to find nearest package.json -> true served app folder!
	searchStart := pi.Cwd
	if scriptPath != "" {
		if dirExists(scriptPath) {
			searchStart = scriptPath
		} else {
			searchStart = filepath.Dir(scriptPath)
		}
	}

	if pkgDir := findUpwards(searchStart, "package.json", 6); pkgDir != "" {
		pi.ServedDir = pkgDir
		pi.Framework = detectNodeFramework(filepath.Join(pkgDir, "package.json"))
		if fileExists(filepath.Join(pkgDir, "tsconfig.json")) || strings.HasSuffix(strings.ToLower(pi.Entrypoint), ".ts") {
			if pi.RuntimeDetail != "" {
				pi.RuntimeDetail += " (TypeScript)"
			} else {
				pi.RuntimeDetail = "TypeScript on " + runtimeName
			}
		}
	} else {
		pi.ServedDir = searchStart
	}
	if IsMCPServerCommand(filepath.Base(pi.Exe), pi.Name, pi.Cmdline, pi.Entrypoint) {
		pi.Framework = "MCP Server"
	}
}

func detectNodeFramework(pkgJSONPath string) string {
	data, err := readFileCapped(pkgJSONPath, 2<<20)
	if err != nil {
		return ""
	}
	var pkg struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return ""
	}
	has := func(name string) bool {
		if _, ok := pkg.Dependencies[name]; ok {
			return true
		}
		_, ok := pkg.DevDependencies[name]
		return ok
	}
	switch {
	case has("@modelcontextprotocol/sdk"):
		return "MCP Server"
	case has("next"):
		return "Next.js"
	case has("@nestjs/core"):
		return "NestJS"
	case has("nuxt"):
		return "Nuxt"
	case has("express"):
		return "Express"
	case has("fastify"):
		return "Fastify"
	case has("hono"):
		return "Hono"
	case has("koa"):
		return "Koa"
	case has("vite"):
		return "Vite"
	case has("react"):
		return "React"
	default:
		return ""
	}
}

func (c *ProcessCrawler) inspectPython(pi *model.ProcessInfo, args []string) {
	pi.Runtime = "python"
	vr := c.execVersion(pi.Exe, "--version")
	pi.RuntimeVersion = vr.version
	pi.RuntimeDetail = vr.detail

	var scriptPath string
	for i := 1; i < len(args); i++ {
		arg := args[i]
		if arg == "-m" && i+1 < len(args) {
			pi.Entrypoint = "-m " + args[i+1]
			mod := strings.ToLower(args[i+1])
			switch {
			case strings.Contains(mod, "uvicorn"):
				pi.Framework = "Uvicorn/FastAPI"
			case strings.Contains(mod, "gunicorn"):
				pi.Framework = "Gunicorn"
			case strings.Contains(mod, "flask"):
				pi.Framework = "Flask"
			case strings.Contains(mod, "celery"):
				pi.Framework = "Celery"
			case strings.Contains(mod, "http.server"):
				pi.Framework = "http.server"
			}
			break
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		pi.Entrypoint = arg
		if strings.HasSuffix(arg, ".py") || strings.Contains(arg, "/") {
			scriptPath = resolvePath(pi.Cwd, arg)
		}
		break
	}

	if strings.Contains(pi.Cmdline, "manage.py") {
		pi.Framework = "Django"
	} else if strings.Contains(pi.Cmdline, "uvicorn") && pi.Framework == "" {
		pi.Framework = "Uvicorn"
	} else if strings.Contains(pi.Cmdline, "gunicorn") && pi.Framework == "" {
		pi.Framework = "Gunicorn"
	}

	startDir := pi.Cwd
	if scriptPath != "" {
		startDir = filepath.Dir(scriptPath)
	}
	for _, marker := range []string{"pyproject.toml", "requirements.txt", "Pipfile", "manage.py"} {
		if d := findUpwards(startDir, marker, 5); d != "" {
			pi.ServedDir = d
			break
		}
	}
	if pi.ServedDir == "" {
		pi.ServedDir = startDir
	}
	if IsMCPServerCommand(filepath.Base(pi.Exe), pi.Name, pi.Cmdline, pi.Entrypoint) {
		pi.Framework = "MCP Server"
	}
}

func (c *ProcessCrawler) inspectDotnet(pi *model.ProcessInfo, args []string) {
	pi.Runtime = "dotnet"
	vr := c.execVersion(pi.Exe, "--version")
	pi.RuntimeVersion = vr.version
	pi.RuntimeDetail = vr.detail

	for i := 1; i < len(args); i++ {
		if strings.HasSuffix(strings.ToLower(args[i]), ".dll") {
			p := resolvePath(pi.Cwd, args[i])
			pi.Entrypoint = filepath.Base(p)
			pi.ServedDir = filepath.Dir(p)
			break
		}
	}
	if pi.ServedDir == "" {
		pi.ServedDir = pi.Cwd
	}
	if pi.ServedDir != "" {
		if dirVer, _ := detectDotnetRuntimeFromDir(pi.ServedDir); dirVer != "" {
			pi.RuntimeVersion = dirVer
			if pi.Framework == "" {
				pi.Framework = "ASP.NET Core / .NET"
			}
		}
	}
}

func (c *ProcessCrawler) inspectRuby(pi *model.ProcessInfo, args []string) {
	pi.Runtime = "ruby"
	vr := c.execVersion(pi.Exe, "-v")
	pi.RuntimeVersion = vr.version
	pi.RuntimeDetail = vr.detail
	low := strings.ToLower(pi.Cmdline)
	switch {
	case strings.Contains(low, "rails"):
		pi.Framework = "Ruby on Rails"
	case strings.Contains(low, "sidekiq"):
		pi.Framework = "Sidekiq"
	case strings.Contains(low, "sinatra"):
		pi.Framework = "Sinatra"
	case strings.Contains(low, "hanami"):
		pi.Framework = "Hanami"
	case strings.Contains(low, "puma"):
		pi.Framework = "Puma"
	}
	if d := findUpwards(pi.Cwd, "Gemfile", 5); d != "" {
		pi.ServedDir = d
	}
}

func (c *ProcessCrawler) inspectPHP(pi *model.ProcessInfo, args []string) {
	pi.Runtime = "php"
	vr := c.execVersion(pi.Exe, "-v")
	pi.RuntimeVersion = vr.version
	pi.RuntimeDetail = vr.detail
	if d := findUpwards(pi.Cwd, "composer.json", 5); d != "" {
		pi.ServedDir = d
	} else if d := findUpwards(pi.Cwd, "wp-config.php", 4); d != "" {
		pi.ServedDir = d
	} else {
		pi.ServedDir = pi.Cwd
	}
	pi.Framework = detectPHPFramework(pi.ServedDir)
}

var (
	reNginxBinVer   = regexp.MustCompile(`nginx/(\d+\.\d+\.\d+)`)
	reApacheBinVer  = regexp.MustCompile(`Apache/(\d+\.\d+\.\d+)`)
	reHAProxyBinVer = regexp.MustCompile(`HAProxy\s+version\s+(\d+\.\d+\.\d+)`)
)

func (c *ProcessCrawler) inspectSimpleService(pi *model.ProcessInfo, rt, flag string, args []string) {
	pi.Runtime = rt
	// Prefer passive read-only binary inspection first (zero process execution, safe across container mount namespaces).
	var vr versionResult
	if runtime.GOOS == "linux" && pi.PID > 0 {
		vr = c.scanBinaryServiceVersion(fmt.Sprintf("/proc/%d/exe", pi.PID), rt)
	}
	if vr.version == "" && pi.Exe != "" {
		vr = c.scanBinaryServiceVersion(pi.Exe, rt)
	}
	if vr.version == "" {
		vr = c.execVersion(pi.Exe, flag)
	}
	pi.RuntimeVersion = vr.version
	pi.RuntimeDetail = vr.detail
	pi.ServedDir = pi.Cwd
	if pi.ServedDir == "" && pi.Exe != "" {
		pi.ServedDir = filepath.Dir(pi.Exe)
	}
}

func (c *ProcessCrawler) scanBinaryServiceVersion(binPath, rt string) versionResult {
	var re *regexp.Regexp
	switch rt {
	case "nginx":
		re = reNginxBinVer
	case "apache":
		re = reApacheBinVer
	case "haproxy":
		re = reHAProxyBinVer
	default:
		return versionResult{}
	}
	key := "binscan|" + rt + "|" + binPath
	if cached, ok := c.versionCache[key]; ok {
		return cached
	}
	data, err := readFileCapped(binPath, 6<<20)
	if err != nil {
		return versionResult{}
	}
	res := versionResult{}
	if m := re.FindSubmatch(data); len(m) == 2 {
		res.version = string(m[1])
		res.detail = string(m[0])
	}
	c.versionCache[key] = res
	return res
}

func (c *ProcessCrawler) inspectGoBinary(pi *model.ProcessInfo, bi *buildinfo.BuildInfo) {
	pi.Runtime = "go"
	rawVer := strings.TrimPrefix(bi.GoVersion, "go")
	if fields := strings.Fields(rawVer); len(fields) > 0 {
		pi.RuntimeVersion = fields[0]
	} else {
		pi.RuntimeVersion = rawVer
	}
	pi.RuntimeDetail = bi.GoVersion
	if bi.Main.Path != "" {
		pi.Entrypoint = bi.Main.Path
	} else {
		pi.Entrypoint = filepath.Base(pi.Exe)
	}
	if pi.Cwd != "" && pi.Cwd != "/" {
		pi.ServedDir = pi.Cwd
	} else {
		pi.ServedDir = filepath.Dir(pi.Exe)
	}
	for _, dep := range bi.Deps {
		switch {
		case strings.Contains(dep.Path, "mcp-go") || strings.Contains(dep.Path, "modelcontextprotocol"):
			pi.Framework = "MCP Server"
		case strings.Contains(dep.Path, "gin-gonic/gin"):
			if pi.Framework == "" {
				pi.Framework = "Gin"
			}
		case strings.Contains(dep.Path, "labstack/echo"):
			if pi.Framework == "" {
				pi.Framework = "Echo"
			}
		case strings.Contains(dep.Path, "gofiber/fiber"):
			if pi.Framework == "" {
				pi.Framework = "Fiber"
			}
		case strings.Contains(dep.Path, "google.golang.org/grpc"):
			if pi.Framework == "" {
				pi.Framework = "gRPC"
			}
		}
	}
	if IsMCPServerCommand(filepath.Base(pi.Exe), pi.Name, pi.Cmdline, pi.Entrypoint) {
		pi.Framework = "MCP Server"
	}
}

func (c *ProcessCrawler) readGoBuildInfo(exe string) *buildinfo.BuildInfo {
	if bi, ok := c.goInfoCache[exe]; ok {
		return bi
	}
	bi, err := buildinfo.ReadFile(exe)
	if err != nil {
		c.goInfoCache[exe] = nil
		return nil
	}
	c.goInfoCache[exe] = bi
	return bi
}

func (c *ProcessCrawler) execVersion(exe string, arg string) versionResult {
	if exe == "" {
		return versionResult{}
	}
	// Fast-path cache lookup (also supports pre-seeded offline unit tests).
	if cached, ok := c.versionCache[exe+"|"+arg]; ok {
		return cached
	}
	// Strict privilege-escalation guard: NEVER execute untrusted user-writable binaries or cross-namespace /proc/<pid>/exe!
	realPath, statKey, trusted := isTrustedExecutable(exe)
	if !trusted {
		return versionResult{}
	}
	key := statKey + "|" + arg
	if cached, ok := c.versionCache[key]; ok {
		return cached
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, realPath, arg)
	out, _ := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))

	res := versionResult{}
	if text != "" {
		firstLine := strings.Split(text, "\n")[0]
		res.detail = truncate(strings.TrimSpace(firstLine), 200)
		if m := reJavaVer.FindStringSubmatch(text); len(m) == 2 {
			res.version = m[1]
		} else if m := reSemver.FindStringSubmatch(firstLine); len(m) == 2 {
			res.version = m[1]
		}
	}

	c.versionCache[key] = res
	return res
}

type pidPortBinding struct {
	ports    []uint32
	bindings []string
	exposure string // internet, network, loopback, none
	outbound []model.OutboundConnection
}

func collectListeningPorts() map[int32]pidPortBinding {
	conns, err := gnet.Connections("tcp")
	if err != nil {
		return make(map[int32]pidPortBinding)
	}
	return indexTCPConnections(conns)
}

func indexTCPConnections(conns []gnet.ConnectionStat) map[int32]pidPortBinding {
	out := make(map[int32]pidPortBinding)
	seenPort := make(map[int32]map[uint32]bool)
	seenBind := make(map[int32]map[string]bool)
	seenOut := make(map[int32]map[string]bool)

	indexTCPListeners(conns, out, seenPort, seenBind)
	indexTCPOutbound(conns, out, seenPort, seenOut)
	return out
}

// indexTCPListeners collects all LISTEN sockets first so Pass 2 accurately distinguishes inbound vs outbound connections.
func indexTCPListeners(conns []gnet.ConnectionStat, out map[int32]pidPortBinding, seenPort map[int32]map[uint32]bool, seenBind map[int32]map[string]bool) {
	for _, conn := range conns {
		if conn.Pid <= 0 || conn.Status != "LISTEN" || conn.Laddr.Port == 0 {
			continue
		}
		if seenPort[conn.Pid] == nil {
			seenPort[conn.Pid] = make(map[uint32]bool)
			seenBind[conn.Pid] = make(map[string]bool)
		}
		entry := out[conn.Pid]
		if !seenPort[conn.Pid][conn.Laddr.Port] {
			seenPort[conn.Pid][conn.Laddr.Port] = true
			entry.ports = append(entry.ports, conn.Laddr.Port)
		}
		ip := strings.TrimSpace(conn.Laddr.IP)
		if ip == "" {
			ip = "0.0.0.0"
		}
		bindStr := fmt.Sprintf("%s:%d", ip, conn.Laddr.Port)
		if !seenBind[conn.Pid][bindStr] {
			seenBind[conn.Pid][bindStr] = true
			entry.bindings = append(entry.bindings, bindStr)
		}
		exp := classifyBindExposure(ip)
		if exposureRank(exp) > exposureRank(entry.exposure) {
			entry.exposure = exp
		}
		out[conn.Pid] = entry
	}
}

// indexTCPOutbound passively captures established outbound TCP dependencies (including DB2 :50000 & gRPC :50051).
func indexTCPOutbound(conns []gnet.ConnectionStat, out map[int32]pidPortBinding, seenPort map[int32]map[uint32]bool, seenOut map[int32]map[string]bool) {
	for _, conn := range conns {
		rip, ok := filterOutboundConn(conn, seenPort)
		if !ok {
			continue
		}
		if seenOut[conn.Pid] == nil {
			seenOut[conn.Pid] = make(map[string]bool)
		}
		key := net.JoinHostPort(rip, fmt.Sprintf("%d", conn.Raddr.Port))
		if seenOut[conn.Pid][key] {
			continue
		}
		entry := out[conn.Pid]
		if len(entry.outbound) >= 25 {
			continue
		}
		seenOut[conn.Pid][key] = true
		entry.outbound = append(entry.outbound, model.OutboundConnection{
			RemoteIP:   rip,
			RemotePort: conn.Raddr.Port,
			Protocol:   InferServiceProtocol(conn.Raddr.Port),
			State:      "ESTABLISHED",
		})
		out[conn.Pid] = entry
	}
}

func filterOutboundConn(conn gnet.ConnectionStat, seenPort map[int32]map[uint32]bool) (string, bool) {
	if conn.Pid <= 0 || conn.Status != "ESTABLISHED" || conn.Raddr.Port == 0 {
		return "", false
	}
	if seenPort[conn.Pid] != nil && seenPort[conn.Pid][conn.Laddr.Port] {
		return "", false
	}
	if conn.Raddr.Port >= 32768 && conn.Raddr.Port != 50000 && conn.Raddr.Port != 50051 {
		return "", false
	}
	rip := strings.TrimSpace(conn.Raddr.IP)
	if addr, ok := ParseCanonicalIP(rip); ok {
		if addr.IsUnspecified() {
			return "", false
		}
		return addr.String(), true
	}
	if rip == "" || rip == "0.0.0.0" || rip == "::" {
		return "", false
	}
	return rip, true
}

var servicePortProtocols = map[uint32]string{
	5432: "postgres", 5433: "postgres",
	1521: "oracle", 1522: "oracle", 2484: "oracle",
	1433: "mssql",
	3306: "mysql",
	6379: "redis", 6380: "redis",
	27017: "mongodb", 27018: "mongodb",
	9092: "kafka", 9093: "kafka",
	5672: "rabbitmq", 5671: "rabbitmq",
	61616: "activemq",
	446:   "db2", 50000: "db2",
	1414: "ibm-mq",
	9200: "elasticsearch",
	2181: "zookeeper",
	2379: "etcd", 2380: "etcd",
	4222: "nats", 6222: "nats",
	6650: "pulsar", 6651: "pulsar",
	8123: "clickhouse", 9000: "clickhouse",
	8200: "vault",
	8500: "consul",
	9042: "cassandra",
	9090: "prometheus",
	4317: "otlp", 4318: "otlp",
	11211: "memcached",
	11434: "ollama",
	6333:  "qdrant", 6334: "qdrant",
	19530: "milvus",
	443:   "https", 8443: "https", 9443: "https", 9444: "https",
	80: "http", 8080: "http", 8081: "http", 8000: "http", 3000: "http", 4000: "http", 5000: "http",
	50051: "grpc",
}

// InferServiceProtocol maps well-known TCP service ports to readable protocol/datastore names.
func InferServiceProtocol(port uint32) string {
	if proto, ok := servicePortProtocols[port]; ok {
		return proto
	}
	return "tcp"
}

func classifyBindExposure(ipStr string) string {
	if ipStr == "" || ipStr == "0.0.0.0" || ipStr == "::" || ipStr == "*" {
		return "network"
	}
	parsed := net.ParseIP(ipStr)
	if parsed == nil {
		return "network"
	}
	if parsed.IsLoopback() {
		return "loopback"
	}
	if parsed.IsPrivate() || parsed.IsLinkLocalUnicast() {
		return "network"
	}
	return "internet"
}

func exposureRank(e string) int {
	switch e {
	case "internet":
		return 3
	case "network":
		return 2
	case "loopback":
		return 1
	default:
		return 0
	}
}

func resolvePath(cwd, p string) string {
	if p == "" {
		return ""
	}
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	if cwd != "" {
		return filepath.Clean(filepath.Join(cwd, p))
	}
	return filepath.Clean(p)
}

func findUpwards(startDir, filename string, maxDepth int) string {
	dir := startDir
	for i := 0; i < maxDepth && dir != "" && dir != "/" && dir != "."; i++ {
		if fileExists(filepath.Join(dir, filename)) {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	// Require IsRegular() so named pipes (FIFOs) or device nodes inside served directories never hang os.Open.
	return err == nil && st.Mode().IsRegular()
}

func dirExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func isSystemNoiseBinary(exe string) bool {
	lower := strings.ToLower(exe)
	prefixes := []string{
		"/system/", "/usr/libexec/", "/sbin/", "/usr/sbin/",
		"/library/apple/", "/applications/xcode.app/",
	}
	for _, pref := range prefixes {
		if strings.HasPrefix(lower, pref) {
			return true
		}
	}
	return false
}

func truncate(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func applyEnvVersionFallback(pi *model.ProcessInfo, envs []string) {
	kv := make(map[string]string, len(envs))
	for _, e := range envs {
		if k, v, ok := strings.Cut(e, "="); ok {
			kv[k] = v
		}
	}
	var raw string
	switch pi.Runtime {
	case "nodejs":
		raw = kv["NODE_VERSION"]
	case "python":
		raw = kv["PYTHON_VERSION"]
	case "java", "kotlin", "scala":
		raw = kv["JAVA_VERSION"]
	case "go":
		raw = kv["GOLANG_VERSION"]
	case "rust":
		raw = kv["RUST_VERSION"]
	case "elixir":
		raw = kv["ELIXIR_VERSION"]
	case "php":
		raw = kv["PHP_VERSION"]
	case "ruby":
		raw = kv["RUBY_VERSION"]
	case "dotnet":
		raw = kv["DOTNET_VERSION"]
	case "nginx":
		raw = kv["NGINX_VERSION"]
	}
	if raw != "" {
		ver := strings.TrimPrefix(strings.TrimSpace(raw), "v")
		if m := reSemver.FindStringSubmatch(ver); len(m) == 2 {
			pi.RuntimeVersion = m[1]
		} else {
			pi.RuntimeVersion = ver
		}
		if pi.RuntimeDetail == "" {
			pi.RuntimeDetail = pi.Runtime + " " + ver + " (container env)"
		}
	}
}
