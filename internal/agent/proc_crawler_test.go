package agent

import (
	"archive/zip"
	"debug/buildinfo"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/karon-sh/karon/internal/model"
	gnet "github.com/shirou/gopsutil/v4/net"
)

func createTestZip(t *testing.T, path string, entries []string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, name := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte("stub"))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestProcessCrawlerCacheBoundsAndExclusion(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Scan.ExcludePaths = []string{"", "/opt/excluded", "/tmp/ignore-cwd", "secret-worker"}
	c := NewProcessCrawler(cfg)

	for i := 0; i <= maxCrawlerCacheEntries; i++ {
		k := fmt.Sprintf("k-%d", i)
		c.versionCache[k] = versionResult{version: "1.0.0"}
		c.goInfoCache[k] = nil
		c.cobolCache[k] = nil
	}
	c.boundCaches()
	if len(c.versionCache) != 0 || len(c.goInfoCache) != 0 || len(c.cobolCache) != 0 {
		t.Fatalf("boundCaches did not reset oversized caches: v=%d g=%d c=%d", len(c.versionCache), len(c.goInfoCache), len(c.cobolCache))
	}

	if !c.isExcluded("/opt/excluded/bin/app", "/srv", "app") {
		t.Fatal("expected exe prefix exclusion")
	}
	if !c.isExcluded("/usr/bin/node", "/tmp/ignore-cwd/sub", "node index.js") {
		t.Fatal("expected cwd prefix exclusion")
	}
	if !c.isExcluded("/usr/bin/node", "/srv", "node secret-worker.js") {
		t.Fatal("expected cmdline substring exclusion")
	}
	if c.isExcluded("/usr/bin/node", "/srv/app", "node server.js") {
		t.Fatal("unexpected exclusion for normal process")
	}
	_ = collectLocalInterfaceIPs()
}

func TestDetectArtifactModTimePriority(t *testing.T) {
	dir := t.TempDir()
	entryFile := filepath.Join(dir, "app.jar")
	if err := os.WriteFile(entryFile, []byte("jar"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Relative entrypoint
	if mt := detectArtifactModTime(dir, "app.jar", ""); mt.IsZero() {
		t.Fatal("expected non-zero modtime for relative entrypoint")
	}
	// Absolute entrypoint
	if mt := detectArtifactModTime(dir, entryFile, ""); mt.IsZero() {
		t.Fatal("expected non-zero modtime for absolute entrypoint")
	}
	// Manifest marker fallback
	dir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir2, "package.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if mt := detectArtifactModTime(dir2, "-m", ""); mt.IsZero() {
		t.Fatal("expected non-zero modtime for package.json marker")
	}
	// Exe fallback
	exePath := filepath.Join(t.TempDir(), "svcbin")
	if err := os.WriteFile(exePath, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if mt := detectArtifactModTime("", "", exePath); mt.IsZero() {
		t.Fatal("expected non-zero modtime for exe fallback")
	}
	// Completely missing returns zero
	if mt := detectArtifactModTime(filepath.Join(dir, "missing"), "", filepath.Join(dir, "missing-exe")); !mt.IsZero() {
		t.Fatalf("expected zero time for nonexistent paths, got %v", mt)
	}
}

func TestClassifyProcessAcrossRuntimes(t *testing.T) {
	cfg := DefaultConfig()
	c := NewProcessCrawler(cfg)

	// Pre-seed versionCache so tests run offline without invoking binaries
	c.versionCache["/usr/bin/bun|--version"] = versionResult{version: "1.1.20", detail: "1.1.20"}
	c.versionCache["/usr/bin/deno|--version"] = versionResult{version: "1.45.0", detail: "deno 1.45.0"}
	c.versionCache["/usr/bin/dotnet|--version"] = versionResult{version: "8.0.8", detail: "8.0.8"}
	c.versionCache["/usr/sbin/nginx|-v"] = versionResult{version: "1.26.1", detail: "nginx/1.26.1"}
	c.versionCache["/usr/sbin/httpd|-v"] = versionResult{version: "2.4.62", detail: "Apache/2.4.62"}
	c.versionCache["/usr/bin/postgres|--version"] = versionResult{version: "16.4", detail: "postgres 16.4"}
	c.versionCache["/usr/bin/redis-server|--version"] = versionResult{version: "7.2.5", detail: "Redis 7.2.5"}
	c.versionCache["/usr/sbin/mysqld|--version"] = versionResult{version: "8.0.39", detail: "mysqld 8.0.39"}
	c.versionCache["/usr/sbin/mariadbd|--version"] = versionResult{version: "11.4.2", detail: "mariadbd 11.4.2"}
	c.versionCache["/usr/bin/mongod|--version"] = versionResult{version: "7.0.12", detail: "db version v7.0.12"}
	c.versionCache["/usr/bin/envoy|--version"] = versionResult{version: "1.31.0", detail: "envoy 1.31.0"}
	c.versionCache["/usr/sbin/haproxy|-v"] = versionResult{version: "3.0.3", detail: "HAProxy 3.0.3"}
	c.versionCache["/opt/mssql/bin/sqlservr|-v"] = versionResult{version: "16.0.4135", detail: "SQL Server 2022"}

	tmpDir := t.TempDir()
	cases := []struct {
		name     string
		procName string
		exe      string
		args     []string
		wantRT   string
		wantFW   string
	}{
		{"bun", "bun", "/usr/bin/bun", []string{"bun", "run", "index.ts"}, "bun", ""},
		{"deno", "deno", "/usr/bin/deno", []string{"deno", "run", "main.ts"}, "deno", ""},
		{"dotnet", "dotnet", "/usr/bin/dotnet", []string{"dotnet", filepath.Join(tmpDir, "Orders.dll")}, "dotnet", ""},
		{"iis", "w3wp.exe", `C:\Windows\System32\inetsrv\w3wp.exe`, []string{"w3wp.exe", "-ap", "BillingPool"}, "dotnet-framework", "IIS"},
		{"nginx", "nginx", "/usr/sbin/nginx", []string{"nginx", "-g", "daemon off;"}, "nginx", ""},
		{"apache", "httpd", "/usr/sbin/httpd", []string{"httpd", "-DFOREGROUND"}, "apache", ""},
		{"postgres", "postgres", "/usr/bin/postgres", []string{"postgres", "-D", "/var/lib/pg"}, "postgres", ""},
		{"redis", "redis-server", "/usr/bin/redis-server", []string{"redis-server", "*:6379"}, "redis", ""},
		{"mysql", "mysqld", "/usr/sbin/mysqld", []string{"mysqld"}, "mysql", ""},
		{"mariadb", "mariadbd", "/usr/sbin/mariadbd", []string{"mariadbd"}, "mariadb", ""},
		{"mongodb", "mongod", "/usr/bin/mongod", []string{"mongod"}, "mongodb", ""},
		{"envoy", "envoy", "/usr/bin/envoy", []string{"envoy", "-c", "/etc/envoy.yaml"}, "envoy", ""},
		{"haproxy", "haproxy", "/usr/sbin/haproxy", []string{"haproxy", "-f", "/etc/haproxy.cfg"}, "haproxy", ""},
		{"mssql", "sqlservr", "/opt/mssql/bin/sqlservr", []string{"sqlservr"}, "mssql", "Microsoft SQL Server"},
		{"oracle", "ora_pmon_ORCL", "/u01/app/oracle/bin/oracle", []string{"ora_pmon_ORCL"}, "oracle-db", "Oracle Database"},
		{"rabbitmq", "beam.smp", "/usr/lib/erlang/erts/bin/beam.smp", []string{"beam.smp", "-s", "rabbit", "boot"}, "rabbitmq", "RabbitMQ"},
		{"erlang", "beam.smp", "/usr/lib/erlang/erts/bin/beam.smp", []string{"beam.smp", "--", "-root", "/usr/lib/erlang"}, "erlang", ""},
		{"elixir", "elixir", "/usr/bin/elixir", []string{"elixir", "-S", "mix", "phx.server"}, "elixir", "Phoenix"},
		{"cobcrun", "cobcrun", "/usr/bin/cobcrun", []string{"cobcrun", "PAYROLL"}, "cobol", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pi := c.classifyProcess(100, tc.procName, tc.exe, tc.args, strings.Join(tc.args, " "), tmpDir)
			if pi == nil {
				t.Fatalf("classifyProcess(%s) returned nil", tc.name)
			}
			if pi.Runtime != tc.wantRT {
				t.Fatalf("classifyProcess(%s) runtime = %q, want %q", tc.name, pi.Runtime, tc.wantRT)
			}
			if tc.wantFW != "" && !strings.Contains(pi.Framework, tc.wantFW) {
				t.Fatalf("classifyProcess(%s) framework = %q, want substring %q", tc.name, pi.Framework, tc.wantFW)
			}
		})
	}

	// Real Go test binary inspection via os.Executable()
	selfExe, err := os.Executable()
	if err == nil {
		pi := c.classifyProcess(200, "agent.test", selfExe, []string{selfExe}, selfExe, tmpDir)
		if pi == nil || pi.Runtime != "go" || pi.RuntimeVersion == "" {
			t.Fatalf("expected Go runtime for self executable %s, got %+v", selfExe, pi)
		}
		// Second call hits goInfoCache
		if bi := c.readGoBuildInfo(selfExe); bi == nil {
			t.Fatal("expected cached Go buildinfo hit")
		}
	}

	// Non-Go file caches nil buildinfo and returns nil when IncludeAllProcs=false, "native" when true
	nonGo := filepath.Join(tmpDir, "plain.bin")
	if err := os.WriteFile(nonGo, []byte("not a binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if pi := c.classifyProcess(201, "plain.bin", nonGo, []string{nonGo}, nonGo, tmpDir); pi != nil {
		t.Fatalf("expected nil for unknown process when IncludeAllProcs=false, got %+v", pi)
	}
	cfg.Scan.IncludeAllProcs = true
	if pi := c.classifyProcess(202, "plain.bin", nonGo, []string{nonGo}, nonGo, tmpDir); pi == nil || pi.Runtime != "native" {
		t.Fatalf("expected native runtime when IncludeAllProcs=true, got %+v", pi)
	}
}

func TestInspectJVMAndJarMetadataFixtures(t *testing.T) {
	c := NewProcessCrawler(DefaultConfig())
	c.versionCache["/usr/bin/java|-version"] = versionResult{version: "21.0.4", detail: `openjdk version "21.0.4"`}

	dir := t.TempDir()

	// 1. JAR metadata fixtures covering Kotlin, Scala, Spring Boot, Quarkus, Micronaut, Ktor, Akka, Play, ZIO
	jarCases := []struct {
		name     string
		entries  []string
		wantLang string
		wantVer  string
		wantFW   string
	}{
		{"kotlin-spring", []string{"BOOT-INF/lib/kotlin-stdlib-1.9.24.jar", "BOOT-INF/lib/spring-boot-3.3.2.jar"}, "kotlin", "1.9.24", "Spring Boot 3.3.2"},
		{"kotlin-class-ktor", []string{"kotlin/KotlinVersion.class", "io/ktor/server/Engine.class"}, "kotlin", "detected", "Ktor"},
		{"scala-akka", []string{"scala/Predef.class", "akka-actor_2.13-2.6.20.jar"}, "scala", "detected", "Akka / Pekko"},
		{"scala-play", []string{"scala-library-2.13.14.jar", "play-server_2.13.jar"}, "scala", "2.13.14", "Play Framework"},
		{"scala-zio", []string{"scala3-library_3-3.4.2.jar", "zio_3-2.1.0.jar"}, "scala", "3.4.2", "ZIO"},
		{"quarkus", []string{"quarkus-core.jar"}, "", "", "Quarkus"},
		{"micronaut", []string{"micronaut-http.jar"}, "", "", "Micronaut"},
		{"boot-inf-only", []string{"BOOT-INF/classes/App.class"}, "", "", "Spring Boot"},
	}
	for _, tc := range jarCases {
		t.Run(tc.name, func(t *testing.T) {
			jarPath := filepath.Join(dir, tc.name+".jar")
			createTestZip(t, jarPath, tc.entries)
			lang, ver, fw := inspectJarMetadata(jarPath)
			if lang != tc.wantLang || ver != tc.wantVer || fw != tc.wantFW {
				t.Fatalf("inspectJarMetadata(%s) = (%q,%q,%q), want (%q,%q,%q)", tc.name, lang, ver, fw, tc.wantLang, tc.wantVer, tc.wantFW)
			}
		})
	}
	// Invalid zip returns empty
	if lang, ver, fw := inspectJarMetadata(filepath.Join(dir, "nope.jar")); lang != "" || ver != "" || fw != "" {
		t.Fatalf("expected empty for missing jar, got %q %q %q", lang, ver, fw)
	}

	// 2. Tomcat -Dcatalina.base with webapps dir + Kotlin/Scala classpath detection
	catBase := filepath.Join(dir, "tomcat")
	webapps := filepath.Join(catBase, "webapps")
	if err := os.MkdirAll(webapps, 0o755); err != nil {
		t.Fatal(err)
	}
	piTomcat := &model.ProcessInfo{Exe: "/usr/bin/java", Cwd: dir}
	c.inspectJVM(piTomcat, []string{"java", "-Dcatalina.base=" + catBase, "-cp", "/opt/lib/kotlin-stdlib-2.0.0.jar", "org.apache.catalina.startup.Bootstrap"})
	if piTomcat.Framework != "Apache Tomcat" || piTomcat.ServedDir != webapps || piTomcat.Runtime != "kotlin" {
		t.Fatalf("tomcat/kotlin JVM inspection got %+v", piTomcat)
	}

	// 3. Scala classpath + -Dspring. + file-based classpath ServedDir fallback
	cpJar := filepath.Join(dir, "scala-library-2.13.12.jar")
	if err := os.WriteFile(cpJar, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	piScala := &model.ProcessInfo{Exe: "/usr/bin/java", Cwd: dir}
	c.inspectJVM(piScala, []string{"java", "-Dspring.profiles.active=prod", "-classpath", cpJar, "com.example.Main"})
	if piScala.Runtime != "scala" || piScala.Framework != "Spring Boot" || piScala.ServedDir != dir || piScala.Entrypoint != "com.example.Main" {
		t.Fatalf("scala JVM inspection got %+v", piScala)
	}
}

func TestInspectNodePythonDotnetRubyPHPGo(t *testing.T) {
	c := NewProcessCrawler(DefaultConfig())
	c.versionCache["/usr/bin/node|--version"] = versionResult{version: "v20.17.0", detail: "v20.17.0"}
	c.versionCache["/usr/bin/python3|--version"] = versionResult{version: "3.12.5", detail: "Python 3.12.5"}
	c.versionCache["/usr/bin/dotnet|--version"] = versionResult{version: "8.0.8", detail: "8.0.8"}
	c.versionCache["/usr/bin/ruby|-v"] = versionResult{version: "3.3.4", detail: "ruby 3.3.4"}
	c.versionCache["/usr/bin/php|-v"] = versionResult{version: "8.3.10", detail: "PHP 8.3.10"}

	// 1. detectNodeFramework across all supported frameworks + bad/missing JSON
	for dep, wantFW := range map[string]string{
		"next":         "Next.js",
		"@nestjs/core": "NestJS",
		"nuxt":         "Nuxt",
		"express":      "Express",
		"fastify":      "Fastify",
		"hono":         "Hono",
		"koa":          "Koa",
		"vite":         "Vite",
		"react":        "React",
	} {
		p := filepath.Join(t.TempDir(), "package.json")
		body := fmt.Sprintf(`{"devDependencies":{%q:"^1.0.0"}}`, dep)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := detectNodeFramework(p); got != wantFW {
			t.Fatalf("detectNodeFramework(%s) = %q, want %q", dep, got, wantFW)
		}
	}
	badPkg := filepath.Join(t.TempDir(), "package.json")
	_ = os.WriteFile(badPkg, []byte("{invalid"), 0o644)
	if got := detectNodeFramework(badPkg); got != "" {
		t.Fatalf("malformed package.json returned %q", got)
	}

	// 2. inspectNode with -r preload flag + tsconfig.json TypeScript detection
	nodeDir := t.TempDir()
	subDir := filepath.Join(nodeDir, "dist")
	_ = os.MkdirAll(subDir, 0o755)
	_ = os.WriteFile(filepath.Join(nodeDir, "package.json"), []byte(`{"dependencies":{"fastify":"4.0.0"}}`), 0o644)
	_ = os.WriteFile(filepath.Join(nodeDir, "tsconfig.json"), []byte(`{}`), 0o644)
	piNode := &model.ProcessInfo{Exe: "/usr/bin/node", Cwd: subDir}
	c.inspectNode(piNode, "nodejs", []string{"node", "-r", "dotenv/config", "--enable-source-maps", "server.ts"})
	if piNode.ServedDir != nodeDir || piNode.Framework != "Fastify" || !strings.Contains(piNode.RuntimeDetail, "TypeScript") {
		t.Fatalf("inspectNode got %+v", piNode)
	}

	// 3. inspectPython modules + Django manage.py + pyproject.toml walk-up
	pyDir := t.TempDir()
	pySub := filepath.Join(pyDir, "src")
	_ = os.MkdirAll(pySub, 0o755)
	_ = os.WriteFile(filepath.Join(pyDir, "pyproject.toml"), []byte("[project]\nname='api'\n"), 0o644)
	for mod, wantFW := range map[string]string{
		"uvicorn":     "Uvicorn/FastAPI",
		"gunicorn":    "Gunicorn",
		"flask":       "Flask",
		"celery":      "Celery",
		"http.server": "http.server",
	} {
		pi := &model.ProcessInfo{Exe: "/usr/bin/python3", Cwd: pySub}
		c.inspectPython(pi, []string{"python3", "-u", "-m", mod, "app:main"})
		if pi.Framework != wantFW || pi.ServedDir != pyDir {
			t.Fatalf("inspectPython -m %s got fw=%q dir=%q", mod, pi.Framework, pi.ServedDir)
		}
	}
	piDjango := &model.ProcessInfo{Exe: "/usr/bin/python3", Cwd: pySub, Cmdline: "python3 manage.py runserver"}
	c.inspectPython(piDjango, []string{"python3", "manage.py", "runserver"})
	if piDjango.Framework != "Django" {
		t.Fatalf("expected Django, got %q", piDjango.Framework)
	}

	// 4. inspectDotnet with .dll + runtimeconfig.json
	dotnetDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dotnetDir, "Orders.runtimeconfig.json"), []byte(`{"runtimeOptions":{"framework":{"name":"Microsoft.AspNetCore.App","version":"8.0.10"}}}`), 0o644)
	piDotnet := &model.ProcessInfo{Exe: "/usr/bin/dotnet", Cwd: dotnetDir}
	c.inspectDotnet(piDotnet, []string{"dotnet", "Orders.dll"})
	if piDotnet.Runtime != "dotnet" || piDotnet.Entrypoint != "Orders.dll" || piDotnet.RuntimeVersion != "8.0.10" || piDotnet.Framework != "ASP.NET Core / .NET" {
		t.Fatalf("inspectDotnet got %+v", piDotnet)
	}

	// 5. inspectRuby frameworks + Gemfile
	rubyDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(rubyDir, "Gemfile"), []byte("source 'https://rubygems.org'\n"), 0o644)
	for cmd, wantFW := range map[string]string{
		"bundle exec rails s":   "Ruby on Rails",
		"bundle exec sidekiq":   "Sidekiq",
		"ruby sinatra_app.rb":   "Sinatra",
		"bundle exec hanami s":  "Hanami",
		"puma -C config/puma":   "Puma",
	} {
		pi := &model.ProcessInfo{Exe: "/usr/bin/ruby", Cwd: rubyDir, Cmdline: cmd}
		c.inspectRuby(pi, strings.Fields(cmd))
		if pi.Framework != wantFW || pi.ServedDir != rubyDir {
			t.Fatalf("inspectRuby(%q) got fw=%q dir=%q", cmd, pi.Framework, pi.ServedDir)
		}
	}

	// 6. inspectPHP wp-config.php & cwd fallback
	wpDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(wpDir, "wp-config.php"), []byte("<?php"), 0o644)
	piPHP := &model.ProcessInfo{Exe: "/usr/bin/php", Cwd: wpDir}
	c.inspectPHP(piPHP, []string{"php-fpm"})
	if piPHP.ServedDir != wpDir {
		t.Fatalf("inspectPHP wp-config got %q, want %q", piPHP.ServedDir, wpDir)
	}

	// 7. inspectGoBinary across frameworks & Cwd="/" fallback
	for depPath, wantFW := range map[string]string{
		"github.com/gin-gonic/gin": "Gin",
		"github.com/labstack/echo": "Echo",
		"github.com/gofiber/fiber": "Fiber",
		"google.golang.org/grpc":   "gRPC",
	} {
		pi := &model.ProcessInfo{Exe: "/opt/bin/svc", Cwd: "/"}
		bi := &buildinfo.BuildInfo{
			GoVersion: "go1.23.4 X:boringcrypto",
			Main:      debug.Module{Path: "example.com/svc"},
			Deps:      []*debug.Module{{Path: depPath, Version: "v1.0.0"}},
		}
		c.inspectGoBinary(pi, bi)
		if pi.Runtime != "go" || pi.RuntimeVersion != "1.23.4" || pi.Framework != wantFW || filepath.ToSlash(pi.ServedDir) != "/opt/bin" || pi.Entrypoint != "example.com/svc" {
			t.Fatalf("inspectGoBinary(%s) got %+v", depPath, pi)
		}
	}
}

func TestIndexTCPConnectionsAndProtocolInference(t *testing.T) {
	conns := []gnet.ConnectionStat{
		// PID 0 ignored
		{Pid: 0, Status: "LISTEN", Laddr: gnet.Addr{IP: "0.0.0.0", Port: 80}},
		// PID 10: listens on loopback:8080, empty IP (0.0.0.0):8080 (dedup port, adds binding, upgrades exposure -> network), public IP:443 (upgrades -> internet)
		{Pid: 10, Status: "LISTEN", Laddr: gnet.Addr{IP: "127.0.0.1", Port: 8080}},
		{Pid: 10, Status: "LISTEN", Laddr: gnet.Addr{IP: "", Port: 8080}},
		{Pid: 10, Status: "LISTEN", Laddr: gnet.Addr{IP: "8.8.8.8", Port: 443}},
		// Inbound connection on listening port 8080 -> must be skipped
		{Pid: 10, Status: "ESTABLISHED", Laddr: gnet.Addr{IP: "10.0.0.5", Port: 8080}, Raddr: gnet.Addr{IP: "10.0.0.99", Port: 5432}},
		// Ephemeral remote port 45000 -> skipped; DB2 50000 & gRPC 50051 -> kept!
		{Pid: 10, Status: "ESTABLISHED", Laddr: gnet.Addr{IP: "10.0.0.5", Port: 51000}, Raddr: gnet.Addr{IP: "10.0.0.20", Port: 45000}},
		{Pid: 10, Status: "ESTABLISHED", Laddr: gnet.Addr{IP: "10.0.0.5", Port: 51001}, Raddr: gnet.Addr{IP: "10.0.0.21", Port: 50000}},
		{Pid: 10, Status: "ESTABLISHED", Laddr: gnet.Addr{IP: "10.0.0.5", Port: 51002}, Raddr: gnet.Addr{IP: "10.0.0.22", Port: 50051}},
		// Duplicate outbound -> deduped
		{Pid: 10, Status: "ESTABLISHED", Laddr: gnet.Addr{IP: "10.0.0.5", Port: 51003}, Raddr: gnet.Addr{IP: "10.0.0.22", Port: 50051}},
		// Wildcard remote IP -> skipped
		{Pid: 10, Status: "ESTABLISHED", Laddr: gnet.Addr{IP: "10.0.0.5", Port: 51004}, Raddr: gnet.Addr{IP: "0.0.0.0", Port: 5432}},
	}
	// Also test 25-outbound cap on PID 20
	for i := 1; i <= 30; i++ {
		conns = append(conns, gnet.ConnectionStat{
			Pid:    20,
			Status: "ESTABLISHED",
			Laddr:  gnet.Addr{IP: "10.0.0.5", Port: uint32(40000 + i)},
			Raddr:  gnet.Addr{IP: fmt.Sprintf("10.1.0.%d", i), Port: 5432},
		})
	}

	indexed := indexTCPConnections(conns)
	pb10, ok := indexed[10]
	if !ok {
		t.Fatal("missing PID 10 in indexTCPConnections")
	}
	if pb10.exposure != "internet" {
		t.Fatalf("PID 10 exposure = %q, want internet", pb10.exposure)
	}
	if len(pb10.ports) != 2 || len(pb10.bindings) != 3 {
		t.Fatalf("PID 10 ports=%v bindings=%v", pb10.ports, pb10.bindings)
	}
	if len(pb10.outbound) != 2 || pb10.outbound[0].Protocol != "db2" || pb10.outbound[1].Protocol != "grpc" {
		t.Fatalf("PID 10 outbound = %+v", pb10.outbound)
	}
	if len(indexed[20].outbound) != 25 {
		t.Fatalf("PID 20 outbound cap = %d, want 25", len(indexed[20].outbound))
	}

	// Verify InferServiceProtocol across all protocol families
	protoCases := map[uint32]string{
		5432: "postgres", 1521: "oracle", 1433: "mssql", 3306: "mysql",
		6379: "redis", 27017: "mongodb", 9092: "kafka", 5672: "rabbitmq",
		61616: "activemq", 50000: "db2", 1414: "ibm-mq", 9200: "elasticsearch",
		2181: "zookeeper", 2379: "etcd", 4222: "nats", 6650: "pulsar",
		8123: "clickhouse", 8200: "vault", 8500: "consul", 9042: "cassandra",
		9090: "prometheus", 4317: "otlp", 11211: "memcached", 11434: "ollama",
		6333: "qdrant", 19530: "milvus", 443: "https", 8080: "http", 50051: "grpc",
		12345: "tcp",
	}
	for port, want := range protoCases {
		if got := InferServiceProtocol(port); got != want {
			t.Fatalf("InferServiceProtocol(%d) = %q, want %q", port, got, want)
		}
	}

	// Helper edge cases
	if classifyBindExposure("not-an-ip") != "network" || classifyBindExposure("169.254.1.1") != "network" || classifyBindExposure("::1") != "loopback" {
		t.Fatal("classifyBindExposure edge case failed")
	}
	if resolvePath("", "") != "" || resolvePath("", "rel/path") != filepath.Clean("rel/path") {
		t.Fatal("resolvePath edge case failed")
	}
	if !isSystemNoiseBinary("/System/Library/CoreServices/foo") || isSystemNoiseBinary("/opt/app/svc") {
		t.Fatal("isSystemNoiseBinary edge case failed")
	}
}
