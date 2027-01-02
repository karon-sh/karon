# Karon

Read-only runtime SBOM, CycloneDX 1.6 CBOM, CISA KEV, and post-quantum TLS discovery in a single zero-CGO Go binary (`<10 MiB` RAM, confined by Linux Landlock LSM).

[![CI](https://github.com/karon-sh/karon/actions/workflows/ci.yml/badge.svg)](https://github.com/karon-sh/karon/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-indigo.svg)](./LICENSE)
[![Live Demo](https://img.shields.io/badge/Live_Demo-demo.karon.sh-6366f1.svg)](https://demo.karon.sh/app)
[![Artifact Hub](https://img.shields.io/endpoint?url=https://artifacthub.io/badge/repository/karon)](https://artifacthub.io/packages/helm/karon/karon)
[![Grafana Dashboard #26317](https://img.shields.io/badge/Grafana_Dashboard-%2326317-f46800.svg)](https://grafana.com/grafana/dashboards/26317)
[![Docs](https://img.shields.io/badge/Docs-karon.sh-06b6d4.svg)](https://karon.sh/)

![Karon Console showing 48 applications across 15 hosts, 114 live processes, 4,837 SBOM libraries, and 3 CISA KEVs](./web/public/showcase/landscape-overview.webp)

Explore the live console at [demo.karon.sh](https://demo.karon.sh) or watch narrated walkthroughs on [YouTube (@karon-sh)](https://www.youtube.com/@karon-sh/videos).

---

## 60-Second Quick Start

Inspect local processes with zero server setup (Linux or macOS):

```bash
curl -fsSL https://karon.sh/install.sh | sudo sh
# On macOS: brew install karon-sh/tap/karon-agent
karon-agent --once --dry-run
```

Deploy to Kubernetes via the Cosign-signed OCI Helm chart:

```bash
helm upgrade --install karon oci://ghcr.io/karon-sh/charts/karon \
  -n karon-system --create-namespace
```

Run the self-contained Docker demo (Web UI, SQLite, OSV.dev, and Anchore Grype):

```bash
docker run -d --name karon-server -p 8080:8080 \
  -e KARON_SEED_DEMO=true -e KARON_ENABLE_GRYPE=true \
  ghcr.io/karon-sh/karon-server:latest
# Open http://localhost:8080
```

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/karon-sh/karon)

---

## Why Karon

Static repo scanners tell you what sits in Git. Karon inspects running hosts, containers, hypervisors, and mainframes to map the exact binaries, libraries, TLS ciphers, and network paths live in production.

| Capability | What Karon Does |
| :--- | :--- |
| **Runtime Discovery** | Crawls live processes, listening sockets, and served directories across 12+ languages (Go, Java/Kotlin/Scala, Node/Bun/Deno, Python, .NET/IIS, Rust, C/C++, PHP, Ruby, Swift, Elixir, COBOL on IBM Z, AIX), backend brokers and datastores (Kafka, Elasticsearch, Postgres, Redis/Valkey, RabbitMQ, Vault, etcd), and AI inference servers (Ollama, vLLM, Triton, TGI, llama.cpp) with CycloneDX ML-BOM and live VRAM residency (`karon:serving_now`). |
| **Kernel Isolation** | Confines `karon-agent` in pure Go (`CGO_ENABLED=0`) on Linux 5.13+ using Linux Landlock LSM (`--landlock=auto\|strict`). Enforces a read-only filesystem allowlist and kernel-level `EACCES` blocks on `/home`, `/root`, `/etc/shadow`, `.ssh`, `.aws`, `.kube`, SSH host private keys, and IPsec secrets. |
| **Post-Quantum CBOM (EO 14412)** | Probes live TLS 1.3 key exchange (`X25519MLKEM768` vs P-256), audits OpenSSH, strongSwan/Libreswan IPsec IKE groups 22/23/24, and nginx/HAProxy DH parameters without subprocesses, detects EC pairing libraries (`blst`, `gnark-crypto`, `py_ecc`, `ark-bls12-381`) and `liboqs` FFI providers, and ships the 5-control `usg-pqc-eo14412` compliance pack. |
| **Reachability & Attack Paths** | Reads Linux `/proc/<pid>/maps` and `/proc/<pid>/fd` passively (`CONFIRMED LOADED`) alongside static entrypoint import reachability (`STATICALLY IMPORTED`), then ranks live TCP service-to-service attack paths using CISA KEV, FIRST.org EPSS, bind exposure, and OpenTelemetry RPS. |
| **Integrations & Bots** | Exports GitHub SARIF 2.1.0, syncs natively to OWASP Dependency-Track and OWASP DefectDojo, ships Grafana Labs Dashboard [`#26317`](https://grafana.com/grafana/dashboards/26317) and a Backstage Entity Card, opens idempotent Linear/Jira/ServiceNow issues, runs guardrailed GitHub/GitLab Fix PR and Slack/Teams SOC bots, and serves 14 read-only MCP tools for Claude Code and GitHub Copilot. |

<details>
<summary>Full runtime, platform & compliance matrix</summary>

### Languages, Runtimes & SBOM Extractors
- **Python**: `poetry.lock`, `uv.lock`, `Pipfile.lock`, `requirements.txt`, FastAPI, Django, Flask, plus static import reachability.
- **JavaScript & TypeScript**: `node`, `bun`, `deno`, `tsx`, Next.js, NestJS, Express, Fastify, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, static SPA/CDN banner scanning under Nginx `root` and Apache `DocumentRoot`, plus static import reachability.
- **Java, Kotlin & Scala**: JVM JAR inspection, Spring Boot, Tomcat, Quarkus, Micronaut, Ktor, Akka/Pekko/Play/ZIO, `pom.xml`, `gradle.lockfile`.
- **C# / .NET & Windows IIS**: `dotnet`, Windows IIS `w3wp.exe` + `applicationHost.config` mapping, `.NET Framework 4.x` (`web.config`), `.NET 5-9` (`*.runtimeconfig.json`), NuGet `*.deps.json`, `packages.lock.json`, `packages.config`, `*.csproj`.
- **Go & Rust**: Go `debug/buildinfo`, `go.mod`, and AST reachability; Rust `rustc` metadata, `.dep-v0` (`cargo-auditable`), `Cargo.lock`, Axum/Actix/Rocket/Tonic.
- **C / C++, PHP, Ruby, Swift, Elixir & COBOL**: Pure-Go ELF/Mach-O `libstdc++`/`libc++` and GCC/Clang `.comment`, `conan.lock`, `vcpkg.json`, `composer.lock`, `Gemfile.lock`, `Package.resolved`, `mix.lock`, and zero-CGO ELF `DT_NEEDED` + `/proc/<pid>/maps` COBOL detection (GnuCOBOL, Micro Focus, IBM COBOL).
- **Backend Brokers, Datastores & Proxies**: Apache Kafka (KRaft, Connect, Schema Registry), ZooKeeper, RabbitMQ (+ Erlang OTP), ActiveMQ/Artemis, Redpanda, NATS, Pulsar, Elasticsearch, OpenSearch, ClickHouse, Cassandra, PostgreSQL, MySQL, Oracle, MSSQL, MongoDB, Redis, Valkey, Memcached, etcd, Nginx, Apache, Envoy, HAProxy, Traefik, Kong, Caddy, Varnish, Vault, Consul, Keycloak, Jenkins, Spark/Flink, Prometheus/Grafana/OTel, backed by 30 EOL lifecycles.
- **AI / LLM & Vector Databases**: Ollama, vLLM, NVIDIA Triton, HuggingFace TGI, llama.cpp, LiteLLM, Qdrant, Milvus, Weaviate, ChromaDB; opt-in loopback VRAM probing (`--probe-ai-vram`) stamping `karon:serving_now`, `karon:vram_probed_at`, and `karon:vram_expires_at`; flags unauthenticated endpoints (`shadow-ai-exposed`) and `.pkl`/`.pt` weights (`unsafe-ml-pickle`).
- **OS Packages & Syft Fallback**: Native `dpkg`, `apk`, `rpm`, and AIX `lslpp` extractors, with optional Anchore Syft auto-invocation when installed.

### Platforms & Agentless Collectors
- **Kubernetes**: Zero-config `hostPID` DaemonSet or sidecar, `/proc/<pid>/cgroup` pod attribution, ClusterIP/Endpoints/Ingress topology resolution, `/version` control-plane EOL, mutable `:latest` / unpinned digest / signature audits.
- **Managed Cloud PaaS & Serverless (Agentless)**: AWS RDS/Aurora, MSK, ElastiCache, EKS (`--aws-paas`), AWS Lambda (`--aws-lambda-only`); GCP Cloud SQL, Memorystore, GKE (`--gcp-paas`), Cloud Functions/Run (`--gcp-only`); Azure PostgreSQL, Redis, AKS (`--azure-paas`), Azure Functions (`--azure-only`).
- **Hypervisors, AIX & Mainframes**: Agentless VMware vCenter/ESXi 6.0-8.0 (`--vcenter-only`), native IBM AIX 7.2/7.3 (`karon-agent-aix-ppc64`), static Linux on IBM Z (`karon-agent-linux-s390x`), agentless classic IBM z/OS via z/OSMF/Zowe (`--zosmf-only`), and a zero-dependency `/bin/sh` probe (`scripts/karon-legacy-probe.sh`) for Linux Kernel 2.6 (SLES 10, RHEL 5/6) and AIX 7.1.

### Security, Governance & Operations
- **Compliance Packs & Audit Evidence**: Built-in `usg-pqc-eo14412`, EU DORA, PCI-DSS 4.0, ISO 27001:2022, EU NIS2, plus custom YAML packs (`--compliance-file`), tamper-evident SHA-256 digests, and SHA-256 hash-chained JSONL SIEM audit logs.
- **Policy, OpenVEX & Remediation**: 8 built-in policy-as-code gates (including pre-deploy `karon-agent --scan-image`), OpenVEX v0.2.0 triage with `409 Conflict` guard against suppressing `CONFIRMED LOADED` CVEs, SPDX license risk governance (`AGPL`/`GPL`/`SSPL`/`BSL`), org-wide and per-app Mend Renovate presets, Top-3 Fixes blast-radius simulator, SBOM drift diffing, and air-gapped Ed25519 offline intel bundles (`--offline`).
- **Enterprise Auth & HA**: SQLite (embedded) or PostgreSQL 16 HA (`pgx/v5` + PgBouncer + optional `--enable-postgres-rls`), provider-agnostic OIDC SSO (Google Workspace, Microsoft Entra ID, Okta, Keycloak, Auth0), SCIM 2.0 group-to-RBAC sync, server-side mTLS agent auth with enrollment rotation, and spoke-to-hub multi-enclave federation.

</details>

---

## Verified Benchmarks (`v2.5.0`)

Measured with `make bench-scale`, nightly 500-process overhead tests, and Go native fuzzing ([scale_bench_test.go](./internal/server/scale_bench_test.go), [v2.5.0 QA Audit](./docs/qa/v2.5.0-eo14412-audit.md)):

| Metric | Workload / Scope | Verified Result |
| :--- | :--- | :--- |
| `GetOverview` (`p99`) | 10,000 hosts / 250,000 SBOMs (materialized rollups) | **60.6 us** |
| `ListApps` (`p99`) | 10,000 hosts / 250,000 SBOMs (materialized rollups) | **0.93 ms** |
| `GetServiceTopology` (`p99`) | 10,000 hosts / 250,000 SBOMs (materialized rollups) | **0.74 ms** |
| `karon-agent` Binary & RAM | Static zero-CGO Go binary (`GOMAXPROCS=1`) | **8.7 MB** binary, **`<10 MiB`** RAM |
| Agent Heap Stability | Nightly 500-process overhead benchmark | **0.00 MB** retained heap delta |
| Security Fuzzing | EO 14412, sensitive-path, and manifest parsers | **590,876+** executions, **0** crashes/panics |

---

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/architecture/karon-runtime-architecture.dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/architecture/karon-runtime-architecture.light.svg" />
  <img alt="Karon Runtime Architecture: Discovery, Ingestion, Enrichment and Trust Boundaries" src="./docs/architecture/karon-runtime-architecture.light.svg" />
</picture>

Primary data flow: `Target Workloads` -> `karon-agent` (read-only inspect, Landlock LSM, on-host redaction) -> `karon-server` (mTLS gzipped snapshot) -> `Inventory Store` (PostgreSQL 16 HA / SQLite) <-> `CVE, CBOM & EOL Engine` (OSV.dev, Anchore Grype, CISA KEV, EPSS, EOL) -> `Web Console & Integrations`.

See [Architecture & Code Analysis](./docs/architecture/README.md) for the interactive offline diagram ([karon-runtime-architecture.html](./docs/architecture/karon-runtime-architecture.html)) and Go/TypeScript module boundary checks.

---

## Production Safety & Footprint

- **Read-only by construction**: `karon-agent` never writes to target app directories, never attaches debuggers, and never signals workloads. Passwords, API keys, bearer tokens, JVM `-D...Password=` flags, and DB URL credentials are scrubbed on-host before snapshots leave the machine.
- **Kernel-enforced Landlock LSM**: On Linux 5.13+, `karon-agent` self-confines all OS threads via `AllThreadsSyscall` (`--landlock=auto|strict|off`) with zero write rights by default (bounded RW only for an explicit `spool_dir` or `enroll_dir`), paired with cross-platform sensitive-path blocking on macOS, Windows, and AIX.
- **Bounded host resources**: Runs with `GOMAXPROCS(1)`, `debug.FreeOSMemory()` after each sweep, `16 MiB` manifest read caps, and a hardened [systemd unit](./deploy/systemd/karon-agent.service) (`ProtectSystem=strict`, `NoNewPrivileges=true`, `CPUQuota=10%`, `MemoryMax=128M`). Measured Linux VM footprint: `4.8 MiB` idle RAM (`9.7 MiB` peak), `2-5 ms` per sweep across 1,000+ OS packages; IBM Z `s390x`: `5 ms` per sweep.
- **Open-core boundary**: Core discovery, Landlock LSM, CycloneDX 1.5/1.6 SBOM/ML-BOM/CBOM, EO 14412 compliance, CISA KEV/EPSS, Fix PR and SOC bots, and 14 MCP tools are Apache-2.0 with zero phone-home telemetry. Managed multi-tenant SaaS and Enterprise WORM/federation options are offered via Karon Cloud.

---

## Deployment & Local Development

### Local Dev Lab & Source Build

```bash
# Install local Go, Syft, Grype, and lab dependencies on macOS (optional)
brew bundle

# Launch karon-server + 3 live workloads (Node.js, Python 3, Go) + karon-agent
make dev-lab
# Open http://127.0.0.1:8080 (Ctrl+C stops all services)
```

Manual build and dry-run:

```bash
make build
./bin/karon-server --addr=:8080 --db=karon.db --web-dir=web/dist --seed-demo
./bin/karon-agent --once --server=http://localhost:8080 --app=local-dev --env=dev --team=engineering
```

<details>
<summary>Self-hosted deployment matrix (Kubernetes, Serverless, VMs, VMware, AIX, IBM Z)</summary>

| Target OS / Platform | Deployment Mode | Command / Artifact |
| :--- | :--- | :--- |
| **Kubernetes (EKS, GKE, AKS, OpenShift)** | Read-only `hostPID` DaemonSet or Sidecar | `oci://ghcr.io/karon-sh/charts/karon` or `deploy/k8s/daemonset.yaml` |
| **AWS Lambda / PaaS** | Agentless SigV4 collector | `karon-agent --aws-lambda-only --aws-region=eu-west-2` / `--aws-paas` |
| **GCP Serverless / PaaS** | Agentless REST collector | `karon-agent --gcp-only --gcp-project=...` / `--gcp-paas` |
| **Azure Functions / PaaS** | Agentless ARM collector | `karon-agent --azure-only --azure-subscription=...` / `--azure-paas` |
| **Linux VMs & Bare Metal** | Static zero-CGO binary (`systemd` / `cron` / Ansible) | `scripts/install-agent.sh`, `deploy/ansible/karon-agent.yml`, `karon-agent-linux-{amd64,arm64,s390x,ppc64le}` |
| **Windows Server & IIS** | Native zero-CGO Windows Service | `scripts/install-agent.ps1` / `karon-agent-windows-amd64.exe` |
| **VMware ESXi (6.0-8.0) & vCenter** | Agentless vSphere REST API | `karon-agent --vcenter-only --vcenter-url=https://vcenter...` |
| **IBM AIX 7.2 / 7.3 (`ppc64`)** | Native Go binary (`oslevel` + `lslpp -Lc`) | `karon-agent-aix-ppc64` (`make build-aix`) |
| **IBM Z / LinuxONE (`s390x`) & z/OS** | Static `s390x` binary or agentless z/OSMF/Zowe | `karon-agent-linux-s390x` or `karon-agent --zosmf-only --zosmf-url=...` |
| **Kernel 2.6 (SLES 10, RHEL 5/6) & AIX 7.1** | Agentless SSH / POSIX `/bin/sh` probe | [scripts/karon-legacy-probe.sh](./scripts/karon-legacy-probe.sh) |

VMware golden images are in [deploy/vmware/cloud-init-karon.yaml](./deploy/vmware/cloud-init-karon.yaml) and [deploy/vmware/karon-vmware.pkr.hcl](./deploy/vmware/karon-vmware.pkr.hcl). Serverless manifests live under [deploy/cloud/](./deploy/cloud/).

</details>

<details>
<summary>Testing suite & reproducible local labs</summary>

| Layer | Command | Coverage |
| :--- | :--- | :--- |
| **Go Unit & Race** | `make test-go` (`go test -v -race ./...`) | Collectors, SBOM/CBOM extractors, Landlock plans, EO 14412 checks, OSV/KEV/EPSS enrichment, SQLite/PostgreSQL stores, API & RBAC. |
| **Frontend Tests** | `make test-web` (`npm --prefix web test`) | Vitest + React Testing Library checks for Console views and API hooks. |
| **Local E2E Lab** | `make test-e2e` (`./scripts/e2e-local.sh`) | Live Node.js, Python 3, and Go servers + `karon-server` + `karon-agent --once` asserting discovered runtimes, served folders, and CycloneDX exports. |
| **Mock Production Lab** | `make mock-prod` / `make mock-prod-verify` | Zero-demo-data Docker Compose lab with PostgreSQL 16, strict X.509 mTLS, Syft, Grype, Prometheus, and live drift injection. |
| **Container, K8s, VM & IBM Z Labs** | `make docker-lab`, `make k8s-lab`, `make vm-lab`, `make mainframe-lab` | Real Alpine + Syft/Grype, local `kind` DaemonSet, Ubuntu Lima VM, and QEMU `s390x` compiled COBOL + z/OSMF emulator. |
| **Clean-Box Guide Check** | `make test-guides` (`./scripts/verify-guides.sh`) | Ephemeral container verification of install, Helm, and Cosign signature checks. |

</details>

---

## Deep Dives & Documentation

### Engineering Deep Dives
- [Auditing Production for the Dec 30 NSA/CISA/NIST Post-Quantum Advisory (EO 14412)](https://karon.hashnode.dev/auditing-production-for-the-dec-30-nsa-cisa-nist-post-quantum-advisory-eo-14412)
- [Self-Confining a Zero-CGO Go Security Agent with Linux Landlock LSM](https://karon.hashnode.dev/self-confining-a-zero-cgo-go-security-agent-with-linux-landlock-lsm)

### Project Guides & References
- **Homepage & 11 Interactive Guides**: [karon.sh](https://karon.sh/?docs=getting-started)
- **Multi-Cloud & Mainframe Verification Lab**: [github.com/karon-sh/karon-cloud-lab](https://github.com/karon-sh/karon-cloud-lab) (OpenTofu lab across AWS, GCP/GKE, Azure, Windows IIS, RHEL 9 SELinux, and IBM Z with zero demo data)
- **Executive & InfoSec**: [Executive Brief (CISO/CIO/CTO)](./docs/EXECUTIVE_BRIEF.md) · [Security Policy & Threat Model](./SECURITY.md) · [v2.5.0 QA Audit](./docs/qa/v2.5.0-eo14412-audit.md)
- **Deployment & Integrations**: [3rd-Party Integrations Cookbook](./docs/INTEGRATIONS.md) · [Kubernetes & Helm Guide](./docs/KUBERNETES.md) · [Multi-Cloud & Serverless Guide](./docs/CLOUD_DEPLOYMENT.md)
- **Project**: [Changelog](./CHANGELOG.md) · [Roadmap](./docs/ROADMAP.md) · [Contributing & DCO](./CONTRIBUTING.md) · [Brewfile](./Brewfile)

---

## License

Copyright 2026 The Karon Team.

Licensed under the Apache License, Version 2.0. See [LICENSE](./LICENSE) and [NOTICE](./NOTICE) for details.
