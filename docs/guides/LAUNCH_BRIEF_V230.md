# Karon v2.3.0 Launch Brief (Show HN & Reddit)

## 1. Quick Founder Brief (What We Are Actually Shipping)

- **Runtime ground truth, not git guesses:** Build-time scanners tell you what is sitting in a repo; Karon tells you what is actually running on hosts right now (runtimes, served directories, loaded libraries in `/proc/<pid>/maps`, TLS ciphers and PQC key exchange, local AI models, and EOL status).
- **Small, read-only, zero-telemetry agent:** Single static Go binary (`CGO_ENABLED=0`), strictly read-only, under 10 MiB RAM (`GOMAXPROCS(1)`), no eBPF kernel modules, no root mutation, zero phone-home telemetry, and on-host credential/JWT redaction before JSON leaves the box.
- **Covers real mixed estates:** Runs on Linux (`amd64`, `arm64`, `s390x`, `ppc64le`), Windows IIS, IBM AIX, Kubernetes, plus agentless polling for IBM z/OSMF and VMware vCenter/ESXi.
- **Standard outputs and real plumbing:** Joins live host inventory with OSV.dev, CISA KEV, EPSS, and `endoflife.date`, exports CycloneDX 1.5/1.6 SBOM/CBOM/ML-BOM and SARIF 2.1.0, and plugs into Prometheus/Grafana, OWASP Dependency-Track, GitHub Code Scanning, Slack, Linear, Jira, and PagerDuty.
- **Apache-2.0 self-hosted core:** Single `karon-server` binary backed by embedded SQLite or PostgreSQL 16 (`pgx/v5`), with optional air-gapped offline intel bundles.

---

## 2. Show HN Draft

**Title:** `Show HN: Karon - Read-only runtime SBOM, CVE, and EOL inventory (<10 MiB Go binary)`

**Body:**

Most teams have git scanners and container scanners, yet when a zero-day or EOL audit lands, answering "which hosts are actually running this library or runtime right now?" still turns into SSH loops and spreadsheets. Git repos go stale, base images drift, and half the estate lives on long-lived VMs, Windows IIS boxes, or legacy Linux hosts that never go through modern CI.

I built Karon (`karon-agent` + `karon-server`, Apache-2.0, pure Go with `CGO_ENABLED=0`) to map what is actually executing on hosts and join it with OSV.dev, CISA KEV, EPSS, and `endoflife.date`. The agent reads process state, listening sockets, served directories, lockfiles/manifests, `/proc/<pid>/maps` (to mark shared libraries and JARs actually mapped in memory), TLS 1.3 key exchange/certificate chains (including `X25519MLKEM768` and `liboqs`), and local AI model servers (Ollama/vLLM/TGI). It runs under 10 MiB RAM (`GOMAXPROCS(1)`), scrubs CLI passwords/tokens/JWTs on-host, and emits standard CycloneDX 1.5/1.6 SBOM/CBOM/ML-BOM and SARIF 2.1.0. Everything feeds into one self-hosted SQLite or PostgreSQL 16 server, with drop-in exports for Prometheus/Grafana, OWASP Dependency-Track, GitHub Code Scanning, Slack, Linear, Jira, and PagerDuty.

You can inspect what the agent collects without sending a byte over the network via `karon-agent --dry-run`. If you just want to click around a live server, there is a public demo instance alongside the repo and two short walkthrough videos:

- GitHub (Apache-2.0): https://github.com/karon-sh/karon
- Live demo console: https://demo.karon.sh
- Docs and installers: https://karon.sh
- Short walkthrough demos: https://youtu.be/WPMxWlPf52k and https://youtu.be/aBI5scSKMd8

**Honest tradeoffs and what Karon does NOT do:**

- **No runtime blocking or EDR:** Karon is strictly read-only. It will never kill a process, block a syscall, or attach `ptrace`. If you need active intrusion prevention or syscall enforcement, use Falco, Tetragon, or an EDR.
- **No eBPF by design:** Skipping eBPF means we do not get kernel-level syscall tracing or dynamic function-call graphs. We made that tradeoff deliberately so the same static binary runs cleanly on older enterprise kernels, restricted containers, Windows IIS, IBM AIX, and `s390x` without kernel headers, BTF, or `CAP_BPF`.
- **Import-level reachability, not full dynamic call graphs:** On Linux we check `/proc/<pid>/maps` and `/proc/<pid>/fd` for loaded native libraries/JARs, and for pure-JS, pure-Python, and Go we parse static import graphs from the running entrypoint (`karon:statically_imported=true`). That narrows down noise fast, but it does not prove a specific vulnerable function inside an imported package is executed at runtime.
- **Polling, not streaming:** The agent sweeps on a jittered interval (default minutes, not milliseconds). Very short-lived cron jobs that start and exit between sweeps will be missed.

Would genuinely appreciate feedback on two things: (1) where the static import / `/proc/maps` reachability approach breaks down on weird real-world layouts (monorepos, fat JARs, custom loaders), and (2) what friction you hit running `karon-agent --dry-run` on your own boxes.

---

## 3. Reddit Draft (`r/netsec`, `r/devops`, `r/selfhosted`)

**Title:** `Karon: Self-hosted, read-only runtime SBOM, CVE, and EOL inventory (single Go binary, SQLite/Postgres, Grafana dashboard, zero telemetry)`

**Body:**

I built an open-source tool called Karon (Apache-2.0) to answer a boring ops question that still hurts during incident response: what runtimes, libraries, TLS certs, and local AI models are actually running across my hosts right now, and which CVEs are actually loaded and reachable?

It is split into two static zero-CGO Go binaries:

1. **`karon-agent`**: Runs strictly read-only under 10 MiB RAM (`GOMAXPROCS(1)`), no eBPF modules, no root mutation, zero phone-home telemetry. It inspects running processes, listening ports, served web/app folders, `/proc/<pid>/maps`, TLS cert expiry and TLS 1.3 key exchange, and local Ollama/vLLM endpoints (opt-in `--probe-ai-vram`). All CLI secrets/tokens/JWTs are scrubbed on-host before export. Works on Linux (`amd64`/`arm64`/`s390x`/`ppc64le`), Kubernetes DaemonSet, Windows IIS, IBM AIX, plus agentless VMware vCenter and z/OSMF polling.
2. **`karon-server`**: Single binary with embedded React UI and SQLite out of the box (or PostgreSQL 16 if you have thousands of hosts). Joins collected CycloneDX 1.5/1.6 SBOMs with OSV.dev, optional Anchore Grype, CISA KEV, EPSS, and `endoflife.date`. Ships with a ready-to-import Grafana 11 dashboard JSON (`deploy/grafana/karon-dashboard.json`, covering all 25 Prometheus `/metrics` families), SARIF 2.1.0 export for GitHub Code Scanning, and native sync for OWASP Dependency-Track, Slack, Linear, Jira, and PagerDuty.

**Quick test without installing a server (prints redacted JSON locally, sends zero bytes):**

```bash
karon-agent --dry-run
```

**Single-command self-hosted server (Docker + SQLite):**

```bash
docker run -d --name karon-server -p 8080:8080 \
  -v karon-data:/data \
  ghcr.io/karon-sh/karon-server:latest --db=/data/karon.db
```

**What it does not do:** It is not an EDR, it does not block traffic or kill processes, and it does not use eBPF (by choice, so it runs on old VMs, homelab ARM boxes, Windows, and hardened kernels without BTF/kernel module headaches).

- Repo: https://github.com/karon-sh/karon
- Live demo: https://demo.karon.sh
- Docs: https://karon.sh
- Short demos: https://youtu.be/WPMxWlPf52k | https://youtu.be/aBI5scSKMd8

Happy to answer questions on the `/proc` inspection limits, secret redaction rules, or self-hosting setup.

---

## 4. Top 5 Honest HN Questions & Crisp Answers

### Q1: Why not just use Trivy, Falco, or Osquery?
Different jobs. Trivy is great at scanning images, filesystems, and git repos at build time, but it does not stay on hosts correlating live processes, served directories, listening bindings, TLS certs, and `/proc/<pid>/maps` across VMs, Windows IIS, AIX, and K8s in one inventory. Falco is a kernel/eBPF runtime threat-detection engine for suspicious syscalls, not an SBOM/CVE/EOL inventory server. Osquery gives you SQL tables on hosts, which is great, but you still have to build and maintain the SBOM parser, lockfile/JAR/frontend extractor, OSV/KEV/EPSS/EOL enrichment pipeline, and web UI on top of it. Karon ships that specific runtime-inventory loop in two small Go binaries.

### Q2: How do you actually guarantee read-only safety and no secret leaks?
Three layers. First, `karon-agent` never opens target files for writing, never calls `ptrace`, never signals target PIDs, and ships with a locked-down systemd unit (`ProtectSystem=strict`, `NoNewPrivileges=true`, `CPUQuota=10%`, `MemoryMax=128M`). Second, subprocess version probes enforce executable trust checks (rejecting `/proc/<pid>/exe`, world/group-writable, setuid, and untrusted paths) and `sshd` hardening parses config files in pure Go without spawning `sshd -T`. Third, on-host redaction strips CLI password/secret flags, DB URL credentials, SAS query params, bearer headers, AWS/GitHub/Slack/GCP tokens, PEM blocks, and raw JWTs before serialization, backed by a Go fuzz target (`internal/agent`, 52k+ fuzz executions, 0 panics). You can verify the exact payload locally with `karon-agent --dry-run` before pointing it at any server.

### Q3: How does pure-JS / Python reachability work without eBPF?
Honest answer: two signals, neither of which pretends to be a full dynamic profiler. For native `.so` libraries and JVM JARs on Linux, the agent reads `/proc/<pid>/maps` and `/proc/<pid>/fd` (capped at 8 MiB per map read with FIFO hang guards) to stamp `karon:loaded_in_memory=true` on components actually mapped into the live process. For pure-JS/Node, pure-Python, and Go (where everything is source files or a static binary), `internal/agent/reachability_static.go` walks the static import graph starting from the process's actual running entrypoint script/package and stamps `karon:statically_imported=true`. That tells you "this running service actually imports package X" vs. "package X is just sitting in `node_modules` or a dev virtualenv," without requiring eBPF or language-specific runtime hooks. It will miss dynamic `eval()` / runtime plugin loading, which we document plainly.

### Q4: Does the <10 MiB agent and single-binary server actually hold up at scale?
We benchmark both in CI. On Linux under systemd, `karon-agent` measures 4.8 MiB idle RAM and 9.7 MiB peak (2-5 ms per sweep across 1,000+ OS packages), enforcing `GOMAXPROCS(1)`, `debug.FreeOSMemory()` after sweeps, 16 MiB manifest read caps, and bounded disk spooling if the server is down. On the server side, SQLite handles single-node fleets up to ~1,000 parallel snapshots/sec (~30,000 hosts on a 5-minute sweep). For larger multi-replica setups, `karon-server` switches to PostgreSQL 16 (`--db=postgres://...`) with PgBouncer transaction pooling and materialized rollups (`make bench-scale`: 10,000 hosts / 250,000 SBOM components served at <1 ms p99 for overview and 0.9-1.7 ms for app listings).

### Q5: What is the business model / open-core split?
Everything in `github.com/karon-sh/karon` is Apache-2.0 with unlimited hosts and zero phone-home telemetry: the full agent, server, SQLite/PostgreSQL HA rollups, SBOM/CBOM/ML-BOM, OSV/Grype/KEV/EPSS/EOL engine, reachability, SARIF, Grafana dashboard, MCP server, Renovate preset, Fix PR bot, Slack/Teams/Linear/Jira/PagerDuty/Dependency-Track integrations, and DORA/PCI-DSS packs. We monetize via Karon Cloud (managed multi-tenant SaaS with per-tenant KMS mTLS CAs, PostgreSQL 16 `FORCE ROW LEVEL SECURITY`, free up to 10 hosts, $49/mo for 50 hosts + $1/extra host) and Enterprise contracts (SCIM 2.0 / SAML, sovereign EU/US shards, S3 Object Lock WORM compliance vaults, dual-audit break-glass, and SLA/DPA). No telemetry, no artificial host caps, and no crippled core in the Apache-2.0 repo.
