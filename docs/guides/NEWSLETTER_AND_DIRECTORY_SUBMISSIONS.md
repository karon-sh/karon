# Karon Newsletter, Directory & Community Submission Kit

Status: **Ready for Founder Review & Submission (Do Not Submit Without Approval)**
Canonical Links:
- Website & Docs: `https://karon.sh`
- GitHub Repo (Apache-2.0): `https://github.com/karon-sh/karon`
- Live Interactive Demo: `https://demo.karon.sh`
- Signed Releases: `https://github.com/karon-sh/karon/releases/tag/v2.4.0`
- Grafana Labs Dashboard: `https://grafana.com/grafana/dashboards/26317`
- Video Walkthrough: `https://youtu.be/WPMxWlPf52k`

---

## 1. OWASP CycloneDX Tool Center (`https://cyclonedx.org/tool-center/`)

- **Tool Name:** Karon
- **Tagline:** Read-only runtime SBOM, CBOM, ML-BOM, and CVE/KEV discovery daemon and central inventory server (CycloneDX 1.5 / 1.6)
- **Publisher / Organization:** Karon (`karon.sh`)
- **License:** Apache-2.0
- **Repository URL:** `https://github.com/karon-sh/karon`
- **Homepage URL:** `https://karon.sh`
- **Categories:** SBOM Author, CBOM Author, ML-BOM Author, VEX (OpenVEX v0.2.0), Vulnerability Analysis, Runtime Inventory
- **Supported Standards:** CycloneDX 1.5, CycloneDX 1.6 (`cryptographic-asset` CBOM, `machine-learning-model` ML-BOM), PURL, SPDX Licenses, OpenVEX v0.2.0, SARIF 2.1.0
- **Description (1 paragraph):**
  Karon is an Apache-2.0 runtime discovery agent (`karon-agent`) and central inventory server (`karon-server`) that generates live CycloneDX 1.5/1.6 SBOMs, CBOMs, and ML-BOMs from what is actually running in production across Linux, Kubernetes, Docker, VMware vCenter/ESXi, Windows/IIS, macOS, IBM AIX, and IBM Z (`s390x` / z/OSMF). The single static zero-CGO Go agent (`< 10 MiB` RAM, Linux Landlock LSM read-only confined) combines optional Syft scanning with native extractors across 10+ language ecosystems, stamps `/proc/<pid>/maps` and `/proc/<pid>/fd` in-memory loaded reachability alongside static import reachability, probes negotiated TLS 1.3 key exchange (`X25519MLKEM768` vs P-256/P-384) and `liboqs` FFI into CycloneDX 1.6 CBOM entries, and joins collected PURLs with OSV.dev, Anchore Grype, CISA KEV, FIRST.org EPSS, and OpenVEX v0.2.0 triage.
- **Tags:** `cyclonedx`, `sbom`, `cbom`, `ml-bom`, `openvex`, `runtime-security`, `pqc`, `go`, `apache-2.0`

---

## 2. tl;dr sec (`https://tldrsec.com`)

- **Submission Type:** Open-Source Security Tool + Technical Deep-Dive (EO 14412 PQC CBOM / Landlock LSM)
- **Title:** Karon: Read-Only `< 10 MiB` Runtime SBOM, CBOM (EO 14412 PQC), and CVE/KEV Atlas (Apache-2.0)
- **Tagline:** Pure-Go Landlock-confined runtime discovery agent + CycloneDX 1.6 CBOM/SBOM/ML-BOM server with in-memory loaded reachability and EO 14412 PQC triage.
- **Description (1 paragraph):**
  Karon is an Apache-2.0 runtime discovery agent and central inventory server built to answer what is actually running in production across Linux, Kubernetes, Windows/IIS, VMware, cloud PaaS, AIX, and IBM Z without eBPF overhead or host mutation. The static zero-CGO Go agent self-confines on Linux 5.13+ via pure-Go Landlock LSM (`AllThreadsSyscall`, syscalls 444/445/446, kernel `EACCES` on `/home`, `/root`, `/etc/shadow`, `.ssh`, `.aws`, `.kube`), proves in-memory loaded reachability via `/proc/<pid>/maps` + `/proc/<pid>/fd` alongside static entrypoint imports, and builds a live CycloneDX 1.6 CBOM probing negotiated TLS 1.3 (`X25519MLKEM768` vs P-256/P-384), leaf chains, legacy TLS fallback, `liboqs` FFI, and passive SSH/IPsec/DH audits mapped to the Dec 30, 2026 NSA/CISA/NIST EO 14412 PQC advisory.
- **Links:**
  - Repo: `https://github.com/karon-sh/karon`
  - Live Demo: `https://demo.karon.sh`
  - EO 14412 Deep-Dive: `docs/guides/BLOG_EO14412_PQC_RUNTIME_CBOM.md`
  - Landlock LSM Deep-Dive: `docs/guides/BLOG_PURE_GO_LANDLOCK_LSM.md`
- **Tags:** `AppSec`, `SBOM`, `CBOM`, `PQC`, `EO14412`, `Landlock`, `Reachability`, `OpenSource`

---

## 3. Golang Weekly (`https://golangweekly.com`)

- **Submission Type:** Technical Article + Open-Source Go Project
- **Title:** Self-Confining a Zero-CGO Go Security Agent with Linux Landlock LSM (`AllThreadsSyscall`)
- **Tagline:** Direct Linux Landlock syscalls (444/445/446) in pure Go with zero dependencies, packed 12-byte UAPI structs, and CGO `EOPNOTSUPP` handling.
- **Description (1 paragraph):**
  A hands-on systems engineering walkthrough of how we confined `karon-agent` (a static zero-CGO Go security daemon under `< 10 MiB` RAM) using Linux Landlock LSM without external libraries or CGO. The post covers uniform asm-generic syscall numbers (444/445/446) and `O_PATH = 0x200000` across `amd64`/`arm64`/`s390x`/`ppc64le`, why Go's 16-byte struct layout safely matches the kernel's packed 12-byte `landlock_path_beneath_attr`, why plain `syscall.Syscall` only confines one M thread and requires `syscall.AllThreadsSyscall` (plus how to handle `EOPNOTSUPP` under `go test -race`), and how we closed relative-path, symlink, and recursive directory escapes verified live on Linux 7.0.14 ABI v8.
- **Links:**
  - Article: `docs/guides/BLOG_PURE_GO_LANDLOCK_LSM.md` (publish URL on Dev.to / `karon.sh`)
  - Source (`landlock_linux.go`): `https://github.com/karon-sh/karon/blob/main/internal/agent/landlock_linux.go`
  - Source (`landlock_plan.go`): `https://github.com/karon-sh/karon/blob/main/internal/agent/landlock_plan.go`
- **Tags:** `golang`, `linux`, `landlock`, `syscalls`, `security`, `zero-cgo`

---

## 4. Console.dev (`https://console.dev`)

- **Submission Type:** Open-Source Developer / Security Tool
- **Title:** Karon
- **Tagline:** Open-source `< 10 MiB` read-only runtime inventory, CycloneDX SBOM/CBOM/ML-BOM, and CVE reachability platform.
- **Description (1 paragraph):**
  Karon maps what is actually executing across production fleets (Kubernetes, Docker, Linux/Windows VMs, cloud PaaS, VMware, AIX, and IBM Z) using a single static zero-CGO Go agent (`< 10 MiB` RAM, read-only, Linux Landlock LSM confined, zero phone-home telemetry) and an embedded SQLite or PostgreSQL server. Instead of dumping thousands of static repo CVEs, Karon joins live CycloneDX 1.5/1.6 SBOMs with `/proc` in-memory loaded reachability, static import reachability, CISA KEV, FIRST.org EPSS, and live listening exposure, plus a runtime CBOM for TLS 1.3 PQC (`X25519MLKEM768`) and EO 14412 triage, built-in read-only MCP server for Claude Code / GitHub Copilot, Backstage entity card, and Grafana dashboard (`26317`).
- **Links:**
  - Repo: `https://github.com/karon-sh/karon`
  - Homepage: `https://karon.sh`
  - Live Demo: `https://demo.karon.sh`
- **Tags:** `devops`, `security`, `sbom`, `cbom`, `go`, `kubernetes`, `open-source`

---

## 5. KubeWeekly (`https://kubeweekly.io`)

- **Submission Type:** Ecosystem Tool / Technical Guide
- **Title:** Zero-Config Kubernetes Runtime SBOM, CBOM, and Service Topology Discovery with Karon (OCI Helm Chart + Landlock DaemonSet)
- **Tagline:** Single `helm upgrade --install` DaemonSet that maps pods, immutable image digests, live loaded CVEs, TLS 1.3 PQC curves, and K8s Service/Ingress attack paths.
- **Description (1 paragraph):**
  Karon is an Apache-2.0 runtime discovery DaemonSet and inventory console installable via a zero-clone OCI Helm chart (`oci://ghcr.io/karon-sh/charts/karon`). Its zero-CGO `< 10 MiB` Go agent joins `/proc/<pid>/cgroup` container IDs with read-only node-scoped Kubernetes Pod, Service, Endpoints, and Ingress metadata (`app.kubernetes.io/name`, `karon.io/team`, `@sha256:` digests) while self-confining in-kernel via Linux Landlock LSM. Out of the box, it audits mutable `:latest` / unpinned / unsigned container images, checks Kubernetes `/version` control-plane EOL, proves in-memory loaded CVE reachability without eBPF kernel modules, probes live TLS 1.3 hybrid PQC (`X25519MLKEM768`), and exports Prometheus metrics with official Grafana Labs Dashboard `26317`.
- **Links:**
  - Repo: `https://github.com/karon-sh/karon`
  - Kubernetes & Helm Guide: `https://github.com/karon-sh/karon/blob/main/docs/KUBERNETES.md`
  - Grafana Dashboard `26317`: `https://grafana.com/grafana/dashboards/26317`
- **Tags:** `kubernetes`, `helm`, `security`, `sbom`, `cbom`, `landlock`, `prometheus`, `grafana`

---

## 6. Software Directories: AlternativeTo, OpenAlternative & Selfh.st

### 6A. AlternativeTo (`https://alternativeto.net`)

- **Name:** Karon
- **Tagline:** Open-source runtime SBOM, CBOM, CVE reachability, and EOL inventory platform
- **License:** Open Source (Apache-2.0)
- **Platforms:** Linux, Kubernetes, Docker, Windows, macOS, Self-Hosted, Web
- **Alternatives To:** Wiz, CrowdStrike Falcon, Trivy, Backstage, Snyk, Anchore Enterprise, Dependency-Track, Qualys VMDR
- **Description (1 paragraph):**
  Karon is a self-hosted, Apache-2.0 runtime discovery daemon and inventory console that maps live production processes, runtimes, EOL versions, CycloneDX 1.5/1.6 SBOMs, cryptographic assets (CBOM), AI/LLM models (ML-BOM), and CVE/KEV reachability across Linux, Kubernetes, Docker, Windows/IIS, VMware, cloud PaaS, AIX, and IBM Z. Its zero-CGO Go agent runs strictly read-only under `< 10 MiB` RAM with Linux Landlock LSM kernel confinement and zero phone-home telemetry, while the server runs on embedded SQLite or PostgreSQL with OSV.dev, Anchore Grype, CISA KEV, EPSS, Prometheus/Grafana (`26317`), OpenVEX, SARIF 2.1.0, and Backstage integration.
- **Links:** `https://karon.sh` | `https://github.com/karon-sh/karon` | `https://demo.karon.sh`
- **Tags:** `sbom`, `vulnerability-scanner`, `runtime-security`, `devsecops`, `self-hosted`, `kubernetes`, `cbom`, `open-source`

### 6B. OpenAlternative (`https://openalternative.co`)

- **Name:** Karon
- **Tagline:** Open-source alternative to Wiz and CrowdStrike asset/vulnerability inventory with `< 10 MiB` Landlock-confined runtime SBOM & CBOM discovery.
- **Alternative To:** Wiz, Snyk, CrowdStrike, Qualys
- **Repository:** `https://github.com/karon-sh/karon`
- **Website:** `https://karon.sh`
- **Description (1 paragraph):**
  Karon is an Apache-2.0 open-source runtime landscape, SBOM/CBOM/ML-BOM, and CVE reachability platform built in Go and React. Drop a single static zero-CGO read-only agent (`< 10 MiB` RAM, Linux Landlock LSM confined) onto hosts or Kubernetes nodes and connect it to a single-binary SQLite or PostgreSQL server to see every running runtime, EOL OS/service, in-memory loaded CVE, CISA KEV, live TLS 1.3 PQC curve (`X25519MLKEM768`), and attack path with zero telemetry and zero vendor lock-in.
- **Tags:** `security`, `devsecops`, `sbom`, `cbom`, `golang`, `self-hosted`, `apache-2.0`

### 6C. Selfh.st (`https://selfh.st/apps/`)

- **Name:** Karon
- **Tagline:** Self-hosted runtime inventory, SBOM/CBOM, EOL tracker, and CVE/KEV dashboard in a single Go binary + SQLite.
- **Category:** Security / Monitoring / Infrastructure
- **License:** Apache-2.0
- **Deployment:** Single static binary, Docker Compose, OCI Helm Chart (`ghcr.io/karon-sh/charts/karon`)
- **Description (1 paragraph):**
  Karon is a lightweight, self-hosted inventory and vulnerability atlas for homelabs and production fleets. Run `karon-server` with embedded SQLite (zero external database needed) and deploy the `< 10 MiB` read-only `karon-agent` on Linux, Docker, Kubernetes, macOS, or Windows to track every running service, runtime version, EOL warning, TLS certificate expiry and PQC readiness, local AI/LLM models (Ollama/vLLM), and live CISA KEV / OSV.dev vulnerabilities, complete with Prometheus `/metrics` and official Grafana Labs Dashboard `26317`.
- **Links:** `https://karon.sh` | `https://github.com/karon-sh/karon` | `https://demo.karon.sh`
- **Tags:** `self-hosted`, `security`, `monitoring`, `sbom`, `docker`, `sqlite`, `grafana`, `go`

---

## 7. Reddit Community Posts (Follow Each Subreddit's Rules & Megathreads)

### 7A. `r/grafana` (Dashboard Showcase + Grafana 11 Compatibility Note)

- **Title:** `Published an Apache-2.0 Grafana 10/11 dashboard for live runtime SBOM, CISA KEV, EOL, and TLS expiry metrics (ID 26317) + the Grafana 11 instant/range quirk we hit`
- **Body:**

```text
We just published our official Prometheus dashboard on Grafana Labs (ID: 26317) for Karon (an open-source Apache-2.0 runtime discovery, SBOM/CBOM, and CVE/KEV server):

https://grafana.com/grafana/dashboards/26317

It covers all 25 live metric families exported by `karon-server` at `GET /metrics`, including:
- CISA KEVs, exploitable CVEs (KEV or EPSS >= 10%), and severity breakdown
- EOL runtimes, EOL hosts, shadow IT processes, and runtime posture findings
- Expiring / expired TLS certificates and agent mTLS client cert expiry countdowns
- Fleet health (online/stale agents, version drift, snapshot ingest rate) and org hygiene score

One Grafana 11 gotcha that might save others time: our initial JSON had PromQL targets with both `"instant": true` and `"range": true` set on stat/timeseries panels. Grafana 10 tolerated it, while live testing against Grafana 11.3.0 surfaced broken queries until we switched all 41 targets cleanly to `"instant": false` with `"range": true`.

There is a 3-service local Docker Compose verification stack (`karon-server --seed-demo` + Prometheus + Grafana 11.3.0) in the repo if you want to spin it up and test in ~30 seconds:
https://github.com/karon-sh/karon/blob/main/deploy/grafana/README.md

Short walkthrough video: https://youtu.be/WPMxWlPf52k
Happy to take feedback on panel layout or PromQL queries!
```

- **Tags / Flair:** `Dashboard` / `Prometheus`

---

### 7B. `r/golang` (Monthly "What are you working on?" / Small Projects Thread)

- **Title / Comment Lead:** `Pure-Go, zero-CGO Linux Landlock LSM self-confinement in karon-agent (raw syscalls 444/445/446 + AllThreadsSyscall)`
- **Body:**

```text
We just shipped pure-Go Linux Landlock LSM confinement in Karon (Apache-2.0 runtime SBOM/CBOM/CVE discovery agent, <10 MiB RAM, zero new Go deps, CGO_ENABLED=0).

A few Go-specific details that might be useful if you are building a Linux security/infra daemon in Go:

1. Syscalls 444 (landlock_create_ruleset), 445 (landlock_add_rule), 446 (landlock_restrict_self), PR_SET_NO_NEW_PRIVS=38, and O_PATH=0x200000 are identical across amd64, arm64, s390x, and ppc64le.
2. Kernel `struct landlock_path_beneath_attr` is packed 12 bytes (`__u64` + `__s32`). A Go struct `{ AllowedAccess uint64; ParentFD int32 }` has zero internal padding at offsets 0 and 8, and `copy_from_user` only reads 12 bytes, so it works on both LE and big-endian s390x without unsafe byte slicing.
3. Because Go starts multiple OS threads before `main()`, plain `syscall.Syscall` only confines one M thread. We use `syscall.AllThreadsSyscall6` (PR_SET_NO_NEW_PRIVS) followed by `syscall.AllThreadsSyscall` (landlock_restrict_self).
4. Under CGO=1 (including `go test -race` on Linux), `AllThreadsSyscall` returns `EOPNOTSUPP`. In `mode=auto` we degrade cleanly with a warning (and fail closed in `mode=strict`), while our Linux test compiles a static `CGO_ENABLED=0` subprocess binary to verify real kernel `EACCES` on `/etc/shadow`, `/home`, `/root`, `.ssh`, `.aws`, and `.kube`.

Code (~314 lines):
- https://github.com/karon-sh/karon/blob/main/internal/agent/landlock_linux.go
- https://github.com/karon-sh/karon/blob/main/internal/agent/landlock_plan.go

Happy to hear feedback or edge cases we should fuzz next!
```

---

### 7C. `r/selfhosted` (New Project / Self-Hosted Showcase or Megathread)

- **Title:** `Karon (Apache-2.0): Lightweight self-hosted runtime inventory, SBOM/CBOM, TLS expiry & CVE/KEV tracker in Go + SQLite`
- **Body:**

```text
I built Karon (Apache-2.0, zero telemetry) to keep track of what is actually running across my Linux VMs, Docker hosts, Kubernetes clusters, and local services without running a heavy enterprise agent or cloud SaaS.

What it does:
- Single static Go server (`karon-server`) with embedded SQLite (or PostgreSQL if you want HA) and a React web console.
- Single static `<10 MiB` read-only Go agent (`karon-agent`) that self-confines on Linux 5.13+ using kernel Landlock LSM (zero write permissions by default; kernel `EACCES` on `/home`, `/root`, `/etc/shadow`, `.ssh`, `.aws`, `.kube`).
- Discovers live processes, exact runtime versions (Node, Python, Go, Java, .NET, Rust, PHP, Ruby, Postgres, Redis, Kafka, Ollama/vLLM, etc.), EOL warnings, expiring TLS certs + TLS 1.3 PQC (`X25519MLKEM768`), and CycloneDX 1.6 SBOMs matched against OSV.dev, Grype, and CISA KEV.
- Exports Prometheus `/metrics` with an official Grafana Labs dashboard (ID `26317`).

Links:
- GitHub (Apache-2.0): https://github.com/karon-sh/karon
- Live Read-Only Demo (seeded data): https://demo.karon.sh
- Docs & Docker Compose: https://karon.sh

Would love feedback from anyone running mixed Docker/VM/homelab setups.
```

---

## Pre-Submission Checklist

1. Verify zero em-dashes (`U+2014`) and zero en-dashes (`U+2013`) across all articles and submissions.
2. Publish `BLOG_EO14412_PQC_RUNTIME_CBOM.md` and `BLOG_PURE_GO_LANDLOCK_LSM.md` with canonical URL `https://karon.sh` first, then paste the live article URLs into the tl;dr sec and Golang Weekly forms.
3. Confirm Founder sign-off before submitting to external directories or Reddit threads.
