package agent

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

// AuditProcessPosture performs strictly read-only runtime hardening & security misconfiguration
// checks across discovered live processes (root execution, debug ports in prod, unencrypted datastores,
// privileged container capabilities, plaintext CLI secrets, and plain HTTP listeners).
func AuditProcessPosture(host model.HostInfo, procs []model.ProcessInfo) []model.SecurityFinding {
	var findings []model.SecurityFinding
	seen := map[string]bool{}
	add := func(f model.SecurityFinding) {
		key := fmt.Sprintf("%s|%d|%s|%s", f.CheckID, f.PID, f.AppName, f.Title)
		if seen[key] {
			return
		}
		seen[key] = true
		findings = append(findings, f)
	}

	isContainer := host.Platform == "kubernetes" || host.Platform == "docker" || host.ContainerID != ""

	for _, p := range procs {
		// 1. Application process running as root / UID 0 / SYSTEM
		userLower := strings.ToLower(strings.TrimSpace(p.User))
		if (userLower == "root" || userLower == "0" || strings.Contains(userLower, `nt authority\system`)) &&
			isAppRuntime(p.Runtime) {
			add(model.SecurityFinding{
				CheckID:     "root-process",
				Severity:    "HIGH",
				Title:       fmt.Sprintf("Application process (%s) running as privileged user %q", p.Runtime, p.User),
				Detail:      fmt.Sprintf("PID %d (%s) serving %s runs as %s — any RCE gives full host/container root access.", p.PID, p.Name, firstStr(p.ServedDir, p.Cwd), p.User),
				Remediation: "Run workload as a dedicated non-root user (USER nonroot / runAsNonRoot: true in Kubernetes).",
				PID:         p.PID,
				ProcessName: p.Name,
				AppName:     p.AppName,
				ServedDir:   p.ServedDir,
			})
		}

		// 2. Exposed remote debug / instrumentation ports (JDWP, Node --inspect, debugpy, delve)
		cmdLower := strings.ToLower(p.Cmdline)
		hasDebugFlag := strings.Contains(cmdLower, "-agentlib:jdwp") ||
			strings.Contains(cmdLower, "-xdebug") ||
			strings.Contains(cmdLower, "--inspect") ||
			strings.Contains(cmdLower, "debugpy") ||
			strings.Contains(cmdLower, "dlv ")
		debugPort, debugExp := findMostExposedPort(p.ListeningPorts, []uint32{5005, 9229, 5678, 2345}, p.ListeningBindings, p.Exposure)
		if (debugPort > 0 || hasDebugFlag) && debugExp != "loopback" && debugExp != "none" {
			portDesc := ""
			if debugPort > 0 {
				portDesc = fmt.Sprintf(" on port %d", debugPort)
			}
			add(model.SecurityFinding{
				CheckID:     "debug-port-exposed",
				Severity:    "CRITICAL",
				Title:       fmt.Sprintf("Remote debugger enabled on live %s workload%s", p.Runtime, portDesc),
				Detail:      fmt.Sprintf("PID %d (%s) exposes debugging instrumentation (%s exposure) — remote debuggers allow arbitrary code execution without authentication.", p.PID, p.Name, firstStr(debugExp, "network")),
				Remediation: "Disable JDWP / --inspect / debugpy flags in production startup scripts and firewall debug ports.",
				PID:         p.PID,
				ProcessName: p.Name,
				AppName:     p.AppName,
				ServedDir:   p.ServedDir,
			})
		}

		// 3. Unencrypted datastore / broker exposed on all interfaces (0.0.0.0 / ::)
		dsPort, dsExp := findMostExposedPort(p.ListeningPorts, []uint32{6379, 27017, 11211, 9200, 5672}, p.ListeningBindings, p.Exposure)
		if dsPort > 0 && isDatastorePortExposed([]uint32{dsPort}, dsExp) {
			proto := InferServiceProtocol(dsPort)
			add(model.SecurityFinding{
				CheckID:     "unencrypted-datastore",
				Severity:    "CRITICAL",
				Title:       fmt.Sprintf("Unencrypted %s listener (port %d) exposed on %s", proto, dsPort, dsExp),
				Detail:      fmt.Sprintf("PID %d (%s) listens on plaintext %s port %d with %s reachability.", p.PID, p.Name, proto, dsPort, dsExp),
				Remediation: fmt.Sprintf("Bind %s to localhost/private VLAN and enforce TLS + authentication.", proto),
				PID:         p.PID,
				ProcessName: p.Name,
				AppName:     p.AppName,
				ServedDir:   p.ServedDir,
			})
		}

		// 4. Plaintext secrets passed via process command line (count captured before redaction; secret never stored)
		if p.RedactedSecrets > 0 {
			add(model.SecurityFinding{
				CheckID:     "secret-in-cmdline",
				Severity:    "HIGH",
				Title:       fmt.Sprintf("%d plaintext secret(s) exposed in process CLI arguments", p.RedactedSecrets),
				Detail:      fmt.Sprintf("PID %d (%s) received credential/token flags in /proc/%d/cmdline (visible to local users via ps aux; scrubbed by Karon before transit).", p.PID, p.Name, p.PID),
				Remediation: "Move passwords, tokens, and API keys out of CLI flags into mounted secret files, Vault, or KMS.",
				PID:         p.PID,
				ProcessName: p.Name,
				AppName:     p.AppName,
				ServedDir:   p.ServedDir,
			})
		}

		// 5. Linux container privileged capabilities check via read-only /proc/<pid>/status CapEff
		if runtime.GOOS == "linux" && isContainer && p.PID > 0 {
			if capHex := readLinuxCapEff(p.PID); HasPrivilegedLinuxCaps(capHex) {
				add(model.SecurityFinding{
					CheckID:     "privileged-container",
					Severity:    "CRITICAL",
					Title:       fmt.Sprintf("Privileged container capabilities (CapEff=%s) on %s", capHex, p.Name),
					Detail:      fmt.Sprintf("PID %d holds CAP_SYS_ADMIN or full effective Linux capabilities inside a container, enabling container escape.", p.PID),
					Remediation: "Set securityContext.privileged: false and capabilities.drop: [ALL] in pod/container spec.",
					PID:         p.PID,
					ProcessName: p.Name,
					AppName:     p.AppName,
					ServedDir:   p.ServedDir,
				})
			}
		}

		// 6. Plaintext HTTP :80 listener without companion TLS (:443 / :8443)
		http80Exp := portSpecificExposure(p.ListeningBindings, 80, p.Exposure)
		if http80Exp != "loopback" && http80Exp != "none" &&
			findMatchingPort(p.ListeningPorts, []uint32{80}) == 80 &&
			findMatchingPort(p.ListeningPorts, []uint32{443, 8443, 9443}) == 0 {
			add(model.SecurityFinding{
				CheckID:     "plaintext-http",
				Severity:    "MEDIUM",
				Title:       fmt.Sprintf("Plaintext HTTP (:80) exposed without TLS on %s", p.Name),
				Detail:      fmt.Sprintf("PID %d (%s) listens on port 80 (%s) with no local TLS listener observed.", p.PID, p.Name, http80Exp),
				Remediation: "Enforce HTTPS/TLS 1.2+ with HSTS or terminate TLS at an authenticated ingress gateway.",
				PID:         p.PID,
				ProcessName: p.Name,
				AppName:     p.AppName,
				ServedDir:   p.ServedDir,
			})
		}

		// 7 & 8. Container image supply-chain hygiene: mutable :latest / untagged image or unpinned digest
		if specRef := firstStr(p.ImageSpec, p.ImageRef); specRef != "" {
			isLatest, missingDigest := InspectContainerImageRef(p.ImageSpec, p.ImageRef)
			if isLatest {
				add(model.SecurityFinding{
					CheckID:     "mutable-image-tag",
					Severity:    "HIGH",
					Title:       fmt.Sprintf("Container uses mutable :latest / untagged image %q", specRef),
					Detail:      fmt.Sprintf("PID %d (%s) is deployed with mutable image reference %q — tags like :latest silently drift across pod restarts and prevent reproducible rollbacks.", p.PID, p.Name, specRef),
					Remediation: "Pin container image to an immutable SHA-256 digest (e.g. image@sha256:...) and verify Cosign signatures in CI/admission.",
					PID:         p.PID,
					ProcessName: p.Name,
					AppName:     p.AppName,
					ServedDir:   p.ServedDir,
				})
			} else if missingDigest {
				add(model.SecurityFinding{
					CheckID:     "unpinned-image-digest",
					Severity:    "MEDIUM",
					Title:       fmt.Sprintf("Container image %q is not pinned to an immutable @sha256 digest", specRef),
					Detail:      fmt.Sprintf("PID %d (%s) references mutable tag %q without a cryptographic @sha256 digest pin in the workload spec.", p.PID, p.Name, specRef),
					Remediation: "Pin the container image tag to its exact OCI digest (image:tag@sha256:...) via Renovate or CI release automation.",
					PID:         p.PID,
					ProcessName: p.Name,
					AppName:     p.AppName,
					ServedDir:   p.ServedDir,
				})
			}
		}

		// 9. Container image Cosign/SLSA signature attestation missing on application containers
		if p.ImageSigned != nil && !*p.ImageSigned && isAppRuntime(p.Runtime) && firstStr(p.ImageSpec, p.ImageRef) != "" {
			add(model.SecurityFinding{
				CheckID:     "unsigned-container-image",
				Severity:    "LOW",
				Title:       fmt.Sprintf("Container image %q has no verified Cosign/SLSA signature attestation", firstStr(p.ImageSpec, p.ImageRef)),
				Detail:      fmt.Sprintf("PID %d (%s) runs container image %q without observed Cosign/SLSA/Kyverno verification metadata.", p.PID, p.Name, firstStr(p.ImageSpec, p.ImageRef)),
				Remediation: "Sign container images with Sigstore Cosign in CI and enforce signature verification via Kyverno, Sigstore Policy Controller, or admission policy.",
				PID:         p.PID,
				ProcessName: p.Name,
				AppName:     p.AppName,
				ServedDir:   p.ServedDir,
			})
		}

		// 10. Apache Kafka plaintext listener (:9092 without SASL_SSL / SSL)
		if p.Runtime == "kafka" {
			kPort := findMatchingPort(p.ListeningPorts, []uint32{9092})
			kExp := portSpecificExposure(p.ListeningBindings, kPort, p.Exposure)
			hasTLS := findMatchingPort(p.ListeningPorts, []uint32{9093, 9094}) > 0 || strings.Contains(cmdLower, "sasl_ssl")
			if kPort == 9092 && kExp != "loopback" && kExp != "none" && !hasTLS {
				add(model.SecurityFinding{
					CheckID:     "kafka-plaintext",
					Severity:    "HIGH",
					Title:       fmt.Sprintf("Apache Kafka plaintext broker (:9092) exposed on %s without SASL_SSL/TLS", kExp),
					Detail:      fmt.Sprintf("PID %d (%s) exposes Kafka port 9092 (%s) with no companion TLS listener (:9093/:9094) observed — unauthenticated clients can produce/consume topics in plaintext.", p.PID, p.Name, kExp),
					Remediation: "Configure listeners=SASL_SSL://:9093 with SCRAM-SHA-512 or mTLS in server.properties and disable PLAINTEXT listeners.",
					PID:         p.PID,
					ProcessName: p.Name,
					AppName:     p.AppName,
					ServedDir:   p.ServedDir,
				})
			}
		}

		// 11. Elasticsearch / OpenSearch with security disabled or exposed unauthenticated
		if p.Runtime == "elasticsearch" || p.Runtime == "opensearch" {
			secDisabled := strings.Contains(cmdLower, "xpack.security.enabled=false") ||
				strings.Contains(cmdLower, "plugins.security.disabled=true")
			_, sExp := findMostExposedPort(p.ListeningPorts, []uint32{9200, 9300}, p.ListeningBindings, p.Exposure)
			if secDisabled && sExp != "loopback" && sExp != "none" {
				add(model.SecurityFinding{
					CheckID:     "search-unauthenticated",
					Severity:    "CRITICAL",
					Title:       fmt.Sprintf("%s security explicitly disabled on %s", p.Framework, firstStr(sExp, "network")),
					Detail:      fmt.Sprintf("PID %d (%s) runs with security flags disabled (%s) — anyone with network reachability can read, dump, or drop indices.", p.PID, p.Name, firstStr(sExp, "network")),
					Remediation: "Enable xpack.security.enabled=true (Elasticsearch) or remove plugins.security.disabled=true (OpenSearch) with TLS + RBAC.",
					PID:         p.PID,
					ProcessName: p.Name,
					AppName:     p.AppName,
					ServedDir:   p.ServedDir,
				})
			}
		}

		// 12. Critical backend control planes exposed without loopback/TLS isolation (ZooKeeper :2181, etcd :2379, Vault -dev, Consul :8500, RabbitMQ mgmt :15672)
		if ctrlPort, cExp := findMostExposedPort(p.ListeningPorts, []uint32{2181, 2379, 8500, 15672}, p.ListeningBindings, p.Exposure); ctrlPort > 0 {
			if cExp != "loopback" && cExp != "none" &&
				(p.Runtime == "zookeeper" || p.Runtime == "etcd" || p.Runtime == "consul" || p.Runtime == "rabbitmq") {
				add(model.SecurityFinding{
					CheckID:     "infra-control-exposed",
					Severity:    "HIGH",
					Title:       fmt.Sprintf("Backend control plane (%s :%d) exposed on %s", firstStr(p.Framework, p.Runtime), ctrlPort, cExp),
					Detail:      fmt.Sprintf("PID %d (%s) exposes sensitive cluster/broker control port %d on %s — unauthorized access risks cluster takeover or message interception.", p.PID, p.Name, ctrlPort, cExp),
					Remediation: "Restrict cluster/management ports to loopback or private management subnets and enforce mTLS client authentication.",
					PID:         p.PID,
					ProcessName: p.Name,
					AppName:     p.AppName,
					ServedDir:   p.ServedDir,
				})
			}
		}
		if p.Runtime == "vault" && (strings.Contains(cmdLower, " -dev") || strings.Contains(cmdLower, " --dev")) {
			add(model.SecurityFinding{
				CheckID:     "infra-control-exposed",
				Severity:    "CRITICAL",
				Title:       "HashiCorp Vault running in insecure -dev mode (unsealed in-memory root token)",
				Detail:      fmt.Sprintf("PID %d (%s) was launched with Vault -dev mode, disabling TLS and storing secrets unencrypted in memory.", p.PID, p.Name),
				Remediation: "Run Vault in production server mode with TLS, KMS auto-unseal, and Raft integrated storage.",
				PID:         p.PID,
				ProcessName: p.Name,
				AppName:     p.AppName,
				ServedDir:   p.ServedDir,
			})
		}

		// 13. Shadow AI / unauthenticated LLM inference endpoint exposed beyond loopback
		if p.Runtime == "ollama" || p.Runtime == "vllm" || p.Runtime == "llama-cpp" || p.Runtime == "triton" || p.Runtime == "tgi" || p.Runtime == "litellm" {
			aiPort, aiExp := findMostExposedPort(p.ListeningPorts, []uint32{11434, 8000, 8001, 8080, 3000, 4000}, p.ListeningBindings, p.Exposure)
			if aiPort > 0 && aiExp != "loopback" && aiExp != "none" {
				add(model.SecurityFinding{
					CheckID:     "shadow-ai-exposed",
					Severity:    "HIGH",
					Title:       fmt.Sprintf("AI/LLM inference endpoint (%s :%d) exposed on %s without gateway auth", firstStr(p.Framework, p.Runtime), aiPort, aiExp),
					Detail:      fmt.Sprintf("PID %d (%s) exposes AI inference server port %d on %s — unauthenticated callers may exfiltrate weights, run unauthorized inference, or leak prompts.", p.PID, p.Name, aiPort, aiExp),
					Remediation: "Bind AI inference servers to 127.0.0.1 and front them with an authenticated TLS gateway or service mesh policy.",
					PID:         p.PID,
					ProcessName: p.Name,
					AppName:     p.AppName,
					ServedDir:   p.ServedDir,
				})
			}
		}

		// 14. Unsafe Python pickle model weights (.pkl/.pt/.pth) loaded by live AI/ML workload
		if isAIRuntime(p.Runtime) || p.Runtime == "python" {
			if pickleHits := DetectUnsafePickleArtifacts(p); len(pickleHits) > 0 {
				add(model.SecurityFinding{
					CheckID:     "unsafe-ml-pickle",
					Severity:    "HIGH",
					Title:       fmt.Sprintf("Unsafe pickle ML model artifact (%s) referenced by live workload %s", pickleHits[0], firstStr(p.AppName, p.Name)),
					Detail:      fmt.Sprintf("PID %d (%s) references Python pickle-serialized model weights (%s) which can execute arbitrary code on deserialization.", p.PID, p.Name, strings.Join(pickleHits, ", ")),
					Remediation: "Convert model weights to .safetensors or .gguf format and enforce weights_only=True / safe deserialization.",
					PID:         p.PID,
					ProcessName: p.Name,
					AppName:     p.AppName,
					ServedDir:   p.ServedDir,
				})
			}
		}

		// 15. Live MCP (Model Context Protocol) server exposed on non-loopback network/internet interface
		if IsMCPProcess(p) {
			mcpPort, mcpExp := findMostExposedAnyPort(p.ListeningPorts, p.ListeningBindings, p.Exposure)
			if mcpPort > 0 && mcpExp != "" && mcpExp != "loopback" && mcpExp != "none" {
				if p.Exposure == "internet" {
					mcpExp = "internet"
				}
				sev := "HIGH"
				if mcpExp == "internet" {
					sev = "CRITICAL"
				}
				add(model.SecurityFinding{
					CheckID:     "mcp-server-exposed",
					Severity:    sev,
					Title:       fmt.Sprintf("MCP server (%s :%d) exposed on %s interface", firstStr(p.AppName, p.Name), mcpPort, mcpExp),
					Detail:      fmt.Sprintf("PID %d (%s) exposes a Model Context Protocol (MCP) tool server on port %d (%s reachability) — unauthenticated network access enables arbitrary tool invocation and prompt/data exfiltration.", p.PID, p.Name, mcpPort, mcpExp),
					Remediation: "Prefer stdio transport or bind MCP HTTP/SSE listeners strictly to 127.0.0.1 behind an authenticated TLS/OAuth2 gateway.",
					PID:         p.PID,
					ProcessName: p.Name,
					AppName:     p.AppName,
					ServedDir:   p.ServedDir,
				})
			}
		}

		// 16. AI inference or MCP server process running as root / UID 0 / SYSTEM
		if (userLower == "root" || userLower == "0" || strings.Contains(userLower, `nt authority\system`)) &&
			IsAIOrMCPProcess(p) {
			add(model.SecurityFinding{
				CheckID:     "ai-agent-root",
				Severity:    "HIGH",
				Title:       fmt.Sprintf("AI/MCP workload (%s) running as privileged user %q", firstStr(p.Framework, p.Runtime), p.User),
				Detail:      fmt.Sprintf("PID %d (%s) runs an AI inference or MCP tool server as %s — prompt injection or tool abuse grants full host/container root privileges.", p.PID, p.Name, p.User),
				Remediation: "Run AI inference engines and MCP servers under a dedicated least-privilege non-root user with read-only filesystem mounts.",
				PID:         p.PID,
				ProcessName: p.Name,
				AppName:     p.AppName,
				ServedDir:   p.ServedDir,
			})
		}
	}

	for _, f := range AuditDeepHardening(host, procs, DeepHardeningOptions{}) {
		add(f)
	}

	return findings
}

// AuditTLSPosture performs strictly read-only cryptographic hygiene checks on observed TLS certificates
// and protocol configurations (weak RSA/DSA keys, MD5/SHA1 signatures, and deprecated TLS 1.0/1.1).
func AuditTLSPosture(certs []model.TLSCertInfo) []model.SecurityFinding {
	var findings []model.SecurityFinding
	seen := map[string]bool{}
	add := func(key string, f model.SecurityFinding) {
		if seen[key] {
			return
		}
		seen[key] = true
		findings = append(findings, f)
	}

	for _, c := range certs {
		cn := firstStr(c.SubjectCN, "unknown-cert")
		pubUpper := strings.ToUpper(strings.TrimSpace(c.PublicKeyAlgo))
		sigUpper := strings.ToUpper(strings.TrimSpace(c.SignatureAlgo))

		var weakReasons []string
		if pubUpper == "RSA" && c.KeySizeBits > 0 && c.KeySizeBits < 2048 {
			weakReasons = append(weakReasons, fmt.Sprintf("RSA-%d (< 2048 bits)", c.KeySizeBits))
		}
		if pubUpper == "DSA" {
			weakReasons = append(weakReasons, "deprecated DSA public key")
		}
		if c.WeakAlgo || isWeakSigAlgo(sigUpper) {
			weakReasons = append(weakReasons, fmt.Sprintf("weak signature algorithm %s", firstStr(c.SignatureAlgo, "MD5/SHA1")))
		}
		if len(weakReasons) > 0 {
			reasonStr := strings.Join(weakReasons, "; ")
			title := fmt.Sprintf("Weak cryptographic key or signature on TLS cert %q (%s)", cn, weakReasons[0])
			add(fmt.Sprintf("weak-crypto-key|%s|%d|%s|%s", cn, c.Port, c.ServedDir, reasonStr), model.SecurityFinding{
				CheckID:     "weak-crypto-key",
				Severity:    "HIGH",
				Title:       title,
				Detail:      fmt.Sprintf("Certificate %q (source=%s, port=%d) uses weak cryptography: %s.", cn, c.Source, c.Port, reasonStr),
				Remediation: "Re-issue certificate with ECDSA P-256/P-384 or RSA >= 2048 bits and SHA-256/SHA-384 signatures, and plan PQC migration (ML-DSA).",
				ProcessName: c.ProcessName,
				ServedDir:   c.ServedDir,
			})
		}

		if isWeakTLSVersion(c.TLSVersion) {
			title := fmt.Sprintf("Deprecated TLS protocol (%s) enabled for %q", c.TLSVersion, cn)
			add(fmt.Sprintf("weak-tls-protocol|%s|%d|%s|%s", cn, c.Port, c.ServedDir, c.TLSVersion), model.SecurityFinding{
				CheckID:     "weak-tls-protocol",
				Severity:    "HIGH",
				Title:       title,
				Detail:      fmt.Sprintf("Observed deprecated protocol %s on %q (source=%s, port=%d) — TLS 1.0/1.1 are prohibited by PCI-DSS 4.0 and NIST SP 800-52r2.", c.TLSVersion, cn, c.Source, c.Port),
				Remediation: "Disable TLS 1.0 and TLS 1.1 in web server/proxy configuration (e.g. ssl_protocols TLSv1.2 TLSv1.3;) and enforce AEAD cipher suites.",
				ProcessName: c.ProcessName,
				ServedDir:   c.ServedDir,
			})
		}
	}

	return findings
}

// AuditHostPosture combines process runtime hardening checks and TLS/cryptographic posture checks.
func AuditHostPosture(host model.HostInfo, procs []model.ProcessInfo, certs []model.TLSCertInfo) []model.SecurityFinding {
	findings := AuditProcessPosture(host, procs)
	findings = append(findings, AuditTLSPosture(certs)...)
	return findings
}

// InspectContainerImageRef classifies an OCI container image reference for supply-chain mutability.
// When specRef (e.g. Kubernetes spec.containers[].image) is present, it is evaluated directly so
// containerd's resolved imageID digest doesn't mask a mutable deployment spec like "node:20-alpine" or "nginx:latest".
func InspectContainerImageRef(specRef, resolvedRef string) (isLatest bool, missingDigest bool) {
	ref := strings.TrimSpace(specRef)
	if ref == "" {
		ref = strings.TrimSpace(resolvedRef)
	}
	if ref == "" {
		return false, false
	}
	// Strip common runtime URI prefixes case-insensitively
	lowerRef := strings.ToLower(ref)
	for _, pref := range []string{"docker-pullable://", "docker://", "containerd://", "cri-o://"} {
		if strings.HasPrefix(lowerRef, pref) {
			ref = strings.TrimSpace(ref[len(pref):])
			break
		}
	}
	if ref == "" {
		return false, false
	}
	// Digest-pinned reference (image@sha256:<hex> or image:tag@sha256:<hex>) is immutable only with valid hex digest
	if idx := strings.Index(strings.ToLower(ref), "@sha256:"); idx > 0 {
		digestHex := strings.TrimSpace(ref[idx+len("@sha256:"):])
		if isHexSHA256Digest(digestHex) {
			return false, false
		}
		// Malformed digest: inspect the pre-'@' reference so :latest / untagged refs are still classified accurately
		ref = strings.TrimSpace(ref[:idx])
		if ref == "" {
			return false, false
		}
	}
	// Isolate the tag portion after the last "/" so registry ports (e.g. localhost:5000/app) aren't mistaken for tags
	lastSlash := strings.LastIndex(ref, "/")
	tail := ref
	if lastSlash >= 0 {
		tail = ref[lastSlash+1:]
	}
	colonIdx := strings.LastIndex(tail, ":")
	if colonIdx < 0 {
		// Untagged image implicitly pulls :latest
		return true, true
	}
	tag := strings.ToLower(strings.TrimSpace(tail[colonIdx+1:]))
	if tag == "" || tag == "latest" || tag == "main" || tag == "master" || tag == "dev" || tag == "edge" || tag == "nightly" {
		return true, true
	}
	// Named semver/variant tag without @sha256 digest pin
	return false, true
}

func isHexSHA256Digest(s string) bool {
	if len(s) < 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func findMostExposedAnyPort(ports []uint32, bindings []string, fallback string) (uint32, string) {
	var bestPort uint32
	bestExp := ""
	bestRank := -1
	for _, p := range ports {
		if p == 0 {
			continue
		}
		exp := portSpecificExposure(bindings, p, fallback)
		rank := exposureRank(exp)
		if bestPort == 0 || rank > bestRank {
			bestPort = p
			bestExp = exp
			bestRank = rank
		}
	}
	if bestPort == 0 {
		for _, b := range bindings {
			host, bPort, err := net.SplitHostPort(strings.TrimSpace(b))
			if err != nil {
				continue
			}
			pn, err := strconv.ParseUint(bPort, 10, 32)
			if err != nil || pn == 0 {
				continue
			}
			exp := classifyBindExposure(host)
			rank := exposureRank(exp)
			if bestPort == 0 || rank > bestRank {
				bestPort = uint32(pn)
				bestExp = exp
				bestRank = rank
			}
		}
	}
	return bestPort, bestExp
}

func findMostExposedPort(ports, candidates []uint32, bindings []string, fallback string) (uint32, string) {
	candSet := make(map[uint32]bool, len(candidates))
	for _, c := range candidates {
		candSet[c] = true
	}
	var bestPort uint32
	bestExp := fallback
	bestRank := -1
	for _, p := range ports {
		if !candSet[p] {
			continue
		}
		exp := portSpecificExposure(bindings, p, fallback)
		rank := exposureRank(exp)
		if bestPort == 0 || rank > bestRank {
			bestPort = p
			bestExp = exp
			bestRank = rank
		}
	}
	return bestPort, bestExp
}

func portSpecificExposure(bindings []string, port uint32, fallback string) string {
	if port == 0 || len(bindings) == 0 {
		return fallback
	}
	wantPort := strconv.FormatUint(uint64(port), 10)
	best := ""
	for _, b := range bindings {
		host, bPort, err := net.SplitHostPort(strings.TrimSpace(b))
		if err != nil || bPort != wantPort {
			continue
		}
		exp := classifyBindExposure(host)
		if exposureRank(exp) > exposureRank(best) {
			best = exp
		}
	}
	if best == "" {
		return fallback
	}
	return best
}

func isAppRuntime(rt string) bool {
	switch strings.ToLower(rt) {
	case "java", "kotlin", "scala", "nodejs", "bun", "deno", "python", "go", "rust",
		"dotnet", "dotnet-framework", "php", "ruby", "swift", "elixir", "cobol", "cpp":
		return true
	default:
		return false
	}
}

func findMatchingPort(ports []uint32, candidates []uint32) uint32 {
	for _, p := range ports {
		for _, c := range candidates {
			if p == c {
				return p
			}
		}
	}
	return 0
}

func isDatastorePortExposed(ports []uint32, exposure string) bool {
	if exposure == "" || exposure == "loopback" || exposure == "none" {
		return false
	}
	return findMatchingPort(ports, []uint32{6379, 27017, 11211, 9200, 5672}) > 0
}

func readLinuxCapEff(pid int32) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
		}
	}
	return ""
}

// HasPrivilegedLinuxCaps inspects a Linux hex CapEff bitmask from /proc/<pid>/status
// and returns true if CAP_SYS_ADMIN (bit 21) or CAP_SYS_PTRACE+CAP_SYS_MODULE are enabled.
func HasPrivilegedLinuxCaps(capHex string) bool {
	clean := strings.TrimSpace(capHex)
	if clean == "" {
		return false
	}
	val, err := strconv.ParseUint(clean, 16, 64)
	if err != nil {
		return false
	}
	const capSysAdmin = uint64(1) << 21
	const capSysModule = uint64(1) << 16
	return (val&capSysAdmin) != 0 || (val&capSysModule) != 0
}

func firstStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
