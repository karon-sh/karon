package agent

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

var (
	reKafkaJarVer      = regexp.MustCompile(`kafka(?:_[\d.]+|-clients|-server-common)?-(\d+\.\d+\.\d+)`)
	reZookeeperJarVer  = regexp.MustCompile(`zookeeper-(\d+\.\d+\.\d+)`)
	reElasticJarVer    = regexp.MustCompile(`elasticsearch(?:-core)?-(\d+\.\d+\.\d+)`)
	reOpenSearchJarVer = regexp.MustCompile(`opensearch(?:-core)?-(\d+\.\d+\.\d+)`)
	reCassandraJarVer  = regexp.MustCompile(`apache-cassandra-(\d+\.\d+\.\d+)`)
	reActiveMQJarVer   = regexp.MustCompile(`(?:activemq-broker|artemis-server|activemq-all)-(\d+\.\d+\.\d+)`)
	rePulsarJarVer     = regexp.MustCompile(`pulsar-(?:broker|common)-(\d+\.\d+\.\d+)`)
	reSparkJarVer      = regexp.MustCompile(`spark-core_[\d.]+-(\d+\.\d+\.\d+)`)
	reFlinkJarVer      = regexp.MustCompile(`flink-(?:dist|runtime)(?:_[\d.]+)?-(\d+\.\d+\.\d+)`)
	reKeycloakJarVer   = regexp.MustCompile(`keycloak-(?:server-spi|core|quarkus-server)-(\d+\.\d+\.\d+)`)
	reRabbitVerPath    = regexp.MustCompile(`rabbitmq_server-(\d+\.\d+\.\d+)`)
	reErlangOTPVer     = regexp.MustCompile(`erts-(\d+\.\d+(?:\.\d+)?)`)
	reRabbitVsnApp     = regexp.MustCompile(`\{vsn\s*,\s*"(\d+\.\d+\.\d+[^"]*)"\}`)
)

type jvmSimpleBackendSpec struct {
	runtime     string
	framework   string
	verRegex    *regexp.Regexp
	homeFlag    string
	argNeedles  []string
	mainNeedles []string
	lowNeedles  []string
	cpNeedles   []string
}

var jvmSimpleBackendSpecs = []jvmSimpleBackendSpec{
	{
		runtime:     "zookeeper",
		framework:   "Apache ZooKeeper",
		verRegex:    reZookeeperJarVer,
		argNeedles:  []string{"QuorumPeerMain"},
		mainNeedles: []string{"quorumpeermain"},
	},
	{
		runtime:     "elasticsearch",
		framework:   "Elasticsearch",
		verRegex:    reElasticJarVer,
		homeFlag:    "-Des.path.home=",
		argNeedles:  []string{"org.elasticsearch.bootstrap.Elasticsearch"},
		mainNeedles: []string{"org.elasticsearch."},
	},
	{
		runtime:     "opensearch",
		framework:   "OpenSearch",
		verRegex:    reOpenSearchJarVer,
		homeFlag:    "-Dopensearch.path.home=",
		argNeedles:  []string{"org.opensearch.bootstrap.OpenSearch"},
		mainNeedles: []string{"org.opensearch."},
	},
	{
		runtime:     "cassandra",
		framework:   "Apache Cassandra",
		verRegex:    reCassandraJarVer,
		homeFlag:    "-Dcassandra.storagedir=",
		argNeedles:  []string{"CassandraDaemon"},
		mainNeedles: []string{"cassandradaemon"},
	},
	{
		runtime:    "pulsar",
		framework:  "Apache Pulsar",
		verRegex:   rePulsarJarVer,
		argNeedles: []string{"org.apache.pulsar."},
	},
	{
		runtime:    "spark",
		framework:  "Apache Spark",
		verRegex:   reSparkJarVer,
		argNeedles: []string{"org.apache.spark.deploy.", "org.apache.spark.executor."},
	},
	{
		runtime:    "flink",
		framework:  "Apache Flink",
		verRegex:   reFlinkJarVer,
		argNeedles: []string{"org.apache.flink.runtime."},
	},
	{
		runtime:    "keycloak",
		framework:  "Keycloak IAM",
		verRegex:   reKeycloakJarVer,
		homeFlag:   "-Dkc.home.dir=",
		lowNeedles: []string{"keycloak"},
		cpNeedles:  []string{"keycloak"},
	},
}

// detectJVMBackendService elevates JVM-hosted backend brokers, search engines, datastores, and
// platform servers (Kafka, ZooKeeper, Elasticsearch, OpenSearch, Cassandra, ActiveMQ/Artemis,
// Pulsar, Spark, Flink, Keycloak, Jenkins) from generic "java" into first-class runtimes with
// exact service versions while preserving the underlying JVM version in RuntimeDetail.
func detectJVMBackendService(pi *model.ProcessInfo, args []string, classpath, mainClass, jarPath string) bool {
	joinedArgs := strings.Join(args, " ")
	lowArgs := strings.ToLower(joinedArgs)
	lowCP := strings.ToLower(classpath)
	lowMain := strings.ToLower(mainClass)
	jvmVer := pi.RuntimeVersion

	if detectKafkaJVMBackend(pi, args, joinedArgs, lowMain, classpath, jvmVer) {
		return true
	}
	if detectActiveMQJVMBackend(pi, args, joinedArgs, lowArgs, classpath, jvmVer) {
		return true
	}
	for _, spec := range jvmSimpleBackendSpecs {
		if matchesJVMBackendSpec(spec, joinedArgs, lowArgs, lowCP, lowMain) {
			ver := extractVersionFromClasspathOrDirs(classpath, pi.Cwd, spec.verRegex)
			homeDir := ""
			if spec.homeFlag != "" {
				homeDir = extractJVMFlagValue(args, spec.homeFlag)
			}
			served := firstNonEmptyPath(homeDir, inferDirFromClasspath(classpath, pi.Cwd), pi.Cwd)
			return applyJVMBackend(pi, spec.runtime, spec.framework, ver, jvmVer, served)
		}
	}
	return detectJenkinsJVMBackend(pi, args, lowArgs, jarPath, jvmVer)
}

func applyJVMBackend(pi *model.ProcessInfo, rt, framework, ver, jvmVer, served string) bool {
	pi.Runtime = rt
	if framework != "" {
		pi.Framework = framework
	}
	if ver != "" {
		pi.RuntimeVersion = ver
		if jvmVer != "" {
			pi.RuntimeDetail = framework + " " + ver + " on JVM " + jvmVer
		} else {
			pi.RuntimeDetail = framework + " " + ver
		}
	} else if jvmVer != "" {
		pi.RuntimeDetail = framework + " on JVM " + jvmVer
	}
	if served != "" {
		pi.ServedDir = served
	}
	return true
}

func matchesJVMBackendSpec(spec jvmSimpleBackendSpec, joinedArgs, lowArgs, lowCP, lowMain string) bool {
	return containsAny(joinedArgs, spec.argNeedles) ||
		containsAny(lowMain, spec.mainNeedles) ||
		containsAny(lowArgs, spec.lowNeedles) ||
		containsAny(lowCP, spec.cpNeedles)
}

func containsAny(haystack string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

func detectKafkaJVMBackend(pi *model.ProcessInfo, args []string, joinedArgs, lowMain, classpath, jvmVer string) bool {
	isKafka := strings.Contains(joinedArgs, "kafka.Kafka") ||
		strings.Contains(lowMain, "kafka.kafka") ||
		strings.Contains(joinedArgs, "ConnectDistributed") ||
		strings.Contains(joinedArgs, "ConnectStandalone") ||
		strings.Contains(joinedArgs, "SchemaRegistryMain")
	if !isKafka {
		return false
	}
	fw := "Apache Kafka (Broker)"
	switch {
	case strings.Contains(joinedArgs, "ConnectDistributed") || strings.Contains(joinedArgs, "ConnectStandalone"):
		fw = "Apache Kafka Connect"
	case strings.Contains(joinedArgs, "SchemaRegistryMain"):
		fw = "Confluent Schema Registry"
	case detectKafkaKRaftMode(args, pi.Cwd):
		fw = "Apache Kafka (KRaft)"
	}
	ver := extractVersionFromClasspathOrDirs(classpath, pi.Cwd, reKafkaJarVer)
	served := firstNonEmptyPath(findKafkaConfigDir(args, pi.Cwd), inferDirFromClasspath(classpath, pi.Cwd), pi.Cwd)
	return applyJVMBackend(pi, "kafka", fw, ver, jvmVer, served)
}

func detectActiveMQJVMBackend(pi *model.ProcessInfo, args []string, joinedArgs, lowArgs, classpath, jvmVer string) bool {
	if !strings.Contains(lowArgs, "activemq") && !strings.Contains(joinedArgs, "org.apache.activemq.artemis") {
		return false
	}
	fw := "Apache ActiveMQ"
	if strings.Contains(lowArgs, "artemis") {
		fw = "Apache ActiveMQ Artemis"
	}
	ver := extractVersionFromClasspathOrDirs(classpath, pi.Cwd, reActiveMQJarVer)
	served := firstNonEmptyPath(
		extractJVMFlagValue(args, "-Dactivemq.home="),
		extractJVMFlagValue(args, "-Dartemis.instance="),
		inferDirFromClasspath(classpath, pi.Cwd),
		pi.Cwd,
	)
	return applyJVMBackend(pi, "activemq", fw, ver, jvmVer, served)
}

func detectJenkinsJVMBackend(pi *model.ProcessInfo, args []string, lowArgs, jarPath, jvmVer string) bool {
	if !strings.HasSuffix(strings.ToLower(jarPath), "jenkins.war") && !strings.Contains(lowArgs, "jenkins.war") {
		return false
	}
	ver := ""
	if jarPath != "" && fileExists(jarPath) {
		ver = extractManifestVersionFromArchive(jarPath, "Jenkins-Version", "Implementation-Version")
	}
	served := firstNonEmptyPath(extractJVMFlagValue(args, "-DJENKINS_HOME="), filepath.Dir(jarPath), pi.Cwd)
	return applyJVMBackend(pi, "jenkins", "Jenkins CI", ver, jvmVer, served)
}

// inspectRabbitMQ extracts RabbitMQ server version and Erlang/OTP runtime detail passively from
// beam.smp command-line paths and rabbit.app metadata without executing external commands.
func inspectRabbitMQ(pi *model.ProcessInfo, args []string, cmdline string) {
	pi.Runtime = "rabbitmq"
	pi.Framework = "RabbitMQ (Erlang/BEAM)"
	if pi.ServedDir == "" {
		pi.ServedDir = pi.Cwd
	}

	var rabbitVer, ertsVer string
	if m := reRabbitVerPath.FindStringSubmatch(cmdline); len(m) == 2 {
		rabbitVer = m[1]
	}
	if m := reErlangOTPVer.FindStringSubmatch(cmdline); len(m) == 2 {
		ertsVer = m[1]
	}
	// Check -pa / -pz beam ebin paths for rabbit.app version declaration (read-only)
	if rabbitVer == "" {
		for i := 0; i < len(args); i++ {
			if (args[i] == "-pa" || args[i] == "-pz") && i+1 < len(args) {
				candidate := filepath.Join(args[i+1], "rabbit.app")
				if data, err := readFileCapped(candidate, 64<<10); err == nil {
					if m := reRabbitVsnApp.FindSubmatch(data); len(m) == 2 {
						rabbitVer = strings.TrimSpace(string(m[1]))
						pi.ServedDir = filepath.Dir(args[i+1])
						break
					}
				}
			}
		}
	}
	pi.RuntimeVersion = rabbitVer
	if rabbitVer != "" && ertsVer != "" {
		pi.RuntimeDetail = "RabbitMQ " + rabbitVer + " (Erlang ERTS " + ertsVer + ")"
	} else if rabbitVer != "" {
		pi.RuntimeDetail = "RabbitMQ " + rabbitVer
	} else if ertsVer != "" {
		pi.RuntimeDetail = "RabbitMQ (Erlang ERTS " + ertsVer + ")"
	}
}

// classifyNativeBackendInfra matches standalone native backend brokers, datastores, proxies,
// secrets managers, and observability daemons (Valkey, Redpanda, NATS, ClickHouse, Memcached,
// etcd, Traefik, Kong, Caddy, Varnish, Vault, Consul, Prometheus, Grafana, OTel Collector).
func (c *ProcessCrawler) classifyNativeBackendInfra(pi *model.ProcessInfo, exeBase, baseName, cmdline string, args []string) bool {
	type nativeSpec struct {
		runtime   string
		framework string
		flag      string
	}
	lookup := map[string]nativeSpec{
		"valkey-server":     {"valkey", "Valkey (Redis-Compatible)", "--version"},
		"redpanda":          {"redpanda", "Redpanda (Kafka-Compatible)", "--version"},
		"nats-server":       {"nats", "NATS Server", "-v"},
		"clickhouse-server": {"clickhouse", "ClickHouse", "--version"},
		"clickhouse":        {"clickhouse", "ClickHouse", "--version"},
		"memcached":         {"memcached", "Memcached", "-V"},
		"etcd":              {"etcd", "etcd KV Store", "--version"},
		"traefik":           {"traefik", "Traefik Proxy", "version"},
		"caddy":             {"caddy", "Caddy Server", "version"},
		"varnishd":          {"varnish", "Varnish Cache", "-V"},
		"vault":             {"vault", "HashiCorp Vault", "version"},
		"consul":            {"consul", "HashiCorp Consul", "version"},
		"prometheus":        {"prometheus", "Prometheus TSDB", "--version"},
		"grafana":           {"grafana", "Grafana", "-v"},
		"grafana-server":    {"grafana", "Grafana", "-v"},
		"otelcol":           {"otel-collector", "OpenTelemetry Collector", "--version"},
		"otelcol-contrib":   {"otel-collector", "OpenTelemetry Collector", "--version"},
	}

	// Detect Kong API Gateway (OpenResty/Nginx with kong prefix/config)
	if (exeBase == "openresty" || exeBase == "nginx" || baseName == "openresty") && strings.Contains(strings.ToLower(cmdline), "kong") {
		c.inspectSimpleService(pi, "kong", "-v", args)
		pi.Framework = "Kong API Gateway"
		return true
	}

	spec, ok := lookup[exeBase]
	if !ok {
		spec, ok = lookup[baseName]
	}
	if !ok {
		return false
	}
	c.inspectSimpleService(pi, spec.runtime, spec.flag, args)
	pi.Framework = spec.framework
	return true
}

func detectKafkaKRaftMode(args []string, cwd string) bool {
	for _, a := range args {
		low := strings.ToLower(a)
		if strings.Contains(low, "kraft") {
			return true
		}
		if strings.HasSuffix(low, ".properties") {
			p := resolvePath(cwd, a)
			if data, err := readFileCapped(p, 128<<10); err == nil {
				for _, line := range strings.Split(string(data), "\n") {
					trimmed := strings.TrimSpace(line)
					if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "!") {
						continue
					}
					if strings.HasPrefix(trimmed, "process.roles=") || strings.HasPrefix(trimmed, "controller.quorum.voters=") {
						return true
					}
				}
			}
		}
	}
	return false
}

func findKafkaConfigDir(args []string, cwd string) string {
	for _, a := range args {
		if strings.HasSuffix(strings.ToLower(a), ".properties") {
			p := resolvePath(cwd, a)
			if fileExists(p) {
				return filepath.Dir(p)
			}
		}
	}
	return ""
}

func extractJVMFlagValue(args []string, prefix string) string {
	for _, a := range args {
		if strings.HasPrefix(a, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(a, prefix))
		}
	}
	return ""
}

func extractVersionFromClasspathOrDirs(classpath, cwd string, re *regexp.Regexp) string {
	if re == nil {
		return ""
	}
	if m := re.FindStringSubmatch(classpath); len(m) == 2 {
		return m[1]
	}
	for _, raw := range strings.Split(classpath, string(os.PathListSeparator)) {
		clean := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(raw), "*"), string(os.PathSeparator))
		if clean == "" {
			continue
		}
		abs := resolvePath(cwd, clean)
		if !dirExists(abs) {
			continue
		}
		entries, err := os.ReadDir(abs)
		if err != nil {
			continue
		}
		for i, ent := range entries {
			if i >= 400 {
				break
			}
			if m := re.FindStringSubmatch(ent.Name()); len(m) == 2 {
				return m[1]
			}
		}
	}
	return ""
}

func inferDirFromClasspath(classpath, cwd string) string {
	for _, raw := range strings.Split(classpath, string(os.PathListSeparator)) {
		clean := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(raw), "*"), string(os.PathSeparator))
		if clean == "" || clean == "." {
			continue
		}
		abs := resolvePath(cwd, clean)
		if dirExists(abs) {
			return abs
		}
		if fileExists(abs) {
			return filepath.Dir(abs)
		}
	}
	return ""
}

func extractManifestVersionFromArchive(archivePath string, keys ...string) string {
	matchKeys := func(text string) string {
		for _, k := range keys {
			re := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(k) + `:\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
			if m := re.FindStringSubmatch(text); len(m) == 2 {
				return m[1]
			}
		}
		return ""
	}
	// First inspect standard ZIP-compressed META-INF/MANIFEST.MF (real WAR/JAR archives).
	if zr, err := zip.OpenReader(archivePath); err == nil {
		defer zr.Close()
		for _, f := range zr.File {
			if strings.EqualFold(f.Name, "META-INF/MANIFEST.MF") {
				if rc, oerr := f.Open(); oerr == nil {
					b, _ := io.ReadAll(io.LimitReader(rc, 256<<10))
					rc.Close()
					if v := matchKeys(string(b)); v != "" {
						return v
					}
				}
				break
			}
		}
	}
	// Fallback raw scan for uncompressed/synthetic fixtures.
	data, err := readFileCapped(archivePath, 4<<20)
	if err != nil {
		return ""
	}
	return matchKeys(string(data))
}

func firstNonEmptyPath(candidates ...string) string {
	for _, c := range candidates {
		if strings.TrimSpace(c) != "" {
			return strings.TrimSpace(c)
		}
	}
	return ""
}
