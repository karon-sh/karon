# Changelog

All notable changes to Karon are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [2.3.0] - 2026-12-30
### Added (Community-Sourced Runtime Depth, AI & PQC Intelligence - Apache-2.0)
- **Entrypoint-to-Symbol Static Reachability (`internal/agent/reachability_static.go`)**: Pure-JS/Node.js, Pure-Python, and Go (`debug/buildinfo` + AST) static import graph analysis stamping `karon:statically_imported=true` on CycloneDX components while preserving the `<10 MiB` RAM budget and 100% read-only guarantees.
- **Opt-In Live AI VRAM Model Probing (`--probe-ai-vram`, `internal/agent/ai_vram_probe.go`)**: Queries loopback Ollama `/api/ps` and local vLLM/TGI/LiteLLM `/v1/models` with strict loopback SSRF enforcement (`127.0.0.1`, `[::1]`, `localhost`, redirects disabled) and stamps actively serving ML-BOM models with `karon:serving_now=true`.
- **Post-Quantum FFI / `liboqs` Runtime CBOM Detection (`internal/agent/cbom_pqc_ffi.go`, `internal/server/cbom_classify.go`)**: Inspects Linux `/proc/<pid>/maps`, ELF `DT_NEEDED`, and FFI lockfiles (`liboqs-python`, `oqs-rs`, `pqcrypto`) to emit `karon:pqc_provider=liboqs` (`ML-KEM,ML-DSA`).
- **Deep TLS 1.3 PQC, Trust-Chain, Fallback & East-West CBOM Probing (`internal/agent/tls_cbom_probe.go`, `internal/server/cbom_tls_enrich.go`)**: Captures negotiated TLS 1.3 key exchange (`X25519MLKEM768` hybrid PQC vs. classical), full `PeerCertificates` trust-anchor chain verification, opt-in legacy TLS 1.0/1.1 fallback probing (`--probe-tls-fallback`), and east-west internal TLS hop discovery with strict cloud IMDS SSRF blocking and zero database schema migrations.
- **Pure-Go Linux `sshd` Effective-Config Completeness (`internal/agent/deep_hardening_sshd.go`)**: Zero `sshd -T` subprocesses; evaluates `-o Key=Value` CLI overrides, upstream OpenSSH implicit `PasswordAuthentication yes`, `PermitEmptyPasswords` / `KbdInteractiveAuthentication` / `ChallengeResponseAuthentication`, and high-risk conditional `Match` blocks (`Match User root`, `Match Address 0.0.0.0/0`).
- **IPv6 IMDS & ECS Task Metadata Egress Detection (`internal/agent/posture_imds.go`)**: Detects egress posture exposure to AWS IPv6 IMDS (`fd00:ec2::254`) and ECS Task Metadata (`169.254.170.2`).

### Added & Live-Verified (OSS AppSec, Observability & Issue Sync)
- **Linear GraphQL Remediation Sync (`POST /api/v1/integrations/linear/sync`, `internal/server/linear_sync.go`)**: Zero new Go dependencies; idempotent remediation sync live-verified against Linear Team `KAR` (`17` created on Pass 1, `0` duplicates on Pass 2).
- **GitHub Code Scanning SARIF 2.1.0 Export (`GET /api/v1/sarif`, `GET /api/v1/apps/{id}/sarif`, `deploy/github-actions/karon-sarif-upload.yml`, `.github/workflows/karon-sarif.yml`)**: RBAC-scoped, redacted SARIF 2.1.0 export live-dogfooded on `karon-sh/karon` in `43s`.
- **Drop-In Grafana 11 Dashboard JSON (`deploy/grafana/karon-dashboard.json`)**: Covers all `25` Prometheus `/metrics` families (`0` invented metrics), live-verified in Docker against Prometheus + Grafana `11.4.0`.
- **OWASP Dependency-Track & DefectDojo Native Sync (`POST /api/v1/integrations/dependency-track/sync`, `POST /api/v1/integrations/defectdojo/sync`, `internal/server/oss_appsec_sync.go`)**: RBAC-enforced, SSRF-hardened native AppSec sync with OWASP Dependency-Track `4.14.8` live-verified (`19/19` CycloneDX 1.6 projects synced and round-tripped).

### Fixed (Real-World Live Integration Hardening)
- **Jira Cloud v3 JQL Search & Team-Managed Fallback (`internal/server/connectors.go`)**: Migrated Jira Cloud search to `/rest/api/3/search/jql` (fixing `/rest/api/2/search` HTTP `410 Gone`) with HTTP `404` Data Center fallback and team-managed `"Task"` issue-type fallback; live-verified (`17` Epics created, `0` duplicates).
- **Strict CycloneDX 1.5/1.6 License & Dependency-Track `4.x` Normalization (`internal/model/types.go:MakeLicenseChoices`)**: Routes compound SPDX expressions to `expression` and non-SPDX names to `license.name`, plus OWASP Dependency-Track `4.x` `cryptographic-asset` classifier normalization.
- **Grafana 11 Stat Panel Deduplication (`deploy/grafana/karon-dashboard.json`)**: Fixed `16` dual `instant`+`range` Prometheus targets that previously duplicated stat panels in Grafana 11.

## [2.2.0] - 2026-12-30
### 10,000-Host Materialized Rollups, OpenTelemetry Traffic Attack-Path Correlation, Live Slack Bot & Published Architecture
- **10,000-Host Materialized Rollups & PgBouncer HA (`internal/server/rollups.go`, `deploy/pgbouncer/`)**: Default-on materialized rollups (`--enable-materialized-rollups` / `KARON_ENABLE_MATERIALIZED_ROLLUPS=true`, `fleet_overview_rollups`, `app_summary_rollups`, `topology_rollups`, schema v16, PostgreSQL 16 `FORCE ROW LEVEL SECURITY` parity), O(1) write invalidation (including multi-tenant PostgreSQL RLS invalidation), admin APIs (`GET/POST /api/v1/admin/rollups/{status,refresh}`), PgBouncer transaction-pooling bundle (`deploy/pgbouncer/pgbouncer.ini`, `deploy/pgbouncer/README.md`), and `make bench-scale` verifying `<150 ms` p99 at 10,000 live hosts & 250,000 SBOM components (`GetOverview` `60.6-76.7 us`, `ListApps` `0.93-1.69 ms`, `GetServiceTopology` `0.74-2.45 ms`).
- **OpenTelemetry Service & Request-Rate Correlation (`internal/server/otel_ingest.go`)**: `POST /api/v1/otel/metrics` (supporting both standard OTLP/HTTP JSON `resourceMetrics` and concise Karon JSON batch, 4 MiB wire and decompressed gzip bomb caps, strict UTC RFC3339 timestamp validation & fail-closed TTL, and independent `--require-agent-mtls` enforcement) plus RBAC-scoped `GET /api/v1/otel/services`, ranking internet-exposed high-traffic Attack Paths ahead of idle services with live RPS/error/p95 badges in the Topology UI and `./scripts/test-otel-correlation.sh`.
- **Live Two-Way Slack Interactivity (`response_url` & `@karon` mentions)**: SSRF-hardened async `https://hooks.slack.com` Block Kit interaction replies, async `app_mention` `chat.postMessage` replies with bounded timeouts and safe outbound HTTP transport, and permanent `https://demo.karon.sh` Slack App integration.
- **Published Runtime Architecture & Zero-Warning Codebase Hygiene**: Published verified Archify v3.5.0 System Architecture & Trust Boundaries diagram on `https://karon.sh/platform` (`/architecture/karon-runtime-architecture.{html,dark.svg,light.svg}`) and eliminated all 26 Go + TypeScript Archify complexity and file-size warnings (0 cycles, 0 boundary violations, 0 unmapped/ambiguous diagram modules).

## [2.1.0] - 2026-12-29
### AI Remediation Bots (PR / SOC / Draft OpenVEX), Deep Windows IIS & Linux Hardening, Air-Gapped Intel & Custom Compliance
- **Guardrailed Remediation PR Bot (GitHub & GitLab, `internal/server/pr_bot.go`)**: `POST /api/v1/remediation/pr` with deterministic manifest patching (`go.mod`, `package.json`, `pom.xml`, `requirements.txt`, `pyproject.toml`, `Dockerfile`, Renovate fallback), dry-run diff previews, opt-in BYO-LLM / local Ollama notes (`KARON_LLM_*`), fail-closed repo allowlist (`KARON_PR_BOT_ALLOWED_REPOS`), per-repo open-PR caps & cooldowns (`bot_actions`), idempotent `karon/fix-*` branches, embedded `karon-agent --scan-image` CI verification commands, and human-merge-only guardrails.
- **Interactive Zero-Day SOC Responder Bot (Slack & MS Teams, `internal/server/soc_bot.go`)**: Cryptographic HMAC-SHA256 + 5-min replay verification, fail-closed channel-to-team RBAC (`KARON_SOC_BOT_CHANNEL_SCOPES`), 3-bucket Noise-vs-Signal triage (`CONFIRMED LOADED + Attack Path` vs `Active In-Memory` vs `On-Disk Only`), interactive Block Kit buttons (**Preview Fix PR**, **Open Fix PR**, **Draft OpenVEX**, **Draft Incident**), proactive `CONFIRMED LOADED` KEV alerts, MS Teams Adaptive Cards 1.4, `deploy/slack/karon-slack-app-manifest.yaml`, `docs/SLACK_SETUP.md`, and `./scripts/test-slack-integration.sh`.
- **Draft-Only OpenVEX & Compliance Assistant (`internal/server/vex_assistant.go`)**: Isolated `vex_drafts` human-approval queue (`/api/v1/vex/drafts/*`, `--vex-draft-min-days=7`, `--vex-draft-min-snapshots=3`) with fail-closed `409 Conflict` block on `CONFIRMED LOADED` CVEs, bot-approver rejection, SHA-256 SIEM auditing, and deterministic `GET /api/v1/compliance/draft-notes`.
- **MCP Server v2.0.0 Expansion (`internal/server/mcp.go`)**: Expanded the strictly read-only, RBAC-scoped, SIEM-audited MCP server from 10 to 14 tools (`karon_get_top_fixes`, `karon_get_loaded_cves`, `karon_get_sbom_diff`, `karon_get_ai_mlbom`) plus 3 resources with recursive secret/IP/JWT sanitization.
- **Deep Windows IIS & Linux Service Hardening (`internal/agent/deep_hardening*.go`)**: Read-only `iis-custom-errors-off`, `iis-elevated-apppool`, `iis-weak-tls-schannel`, `linux-sshd-weak-config`, and `linux-systemd-hardening` checks with strict file-size/depth/cycle caps and credential-skipping parsers.
- **Air-Gapped Ed25519 Offline Intel Bundles, Custom YAML Compliance Frameworks & Historical Executive Time-Travel Diff**: Signed offline OSV/KEV/EPSS/EOL bundles (`--offline`, `--intel-keygen`, `--export-intel-bundle`, `--import-intel-bundle`, `--import-intel-only`, `/api/v1/admin/intel-bundle/{status,import,export}`), `--compliance-file` custom regulatory YAML packs (`GET /api/v1/compliance/frameworks`), and `GET /api/v1/briefing/diff` (`Last 7d` / `Last 30d` / custom range JSON/CSV/PDF).

## [2.0.0] — 2026-12-17
### Enterprise Runtime Atlas, Backend Infrastructure, In-Memory Reachability, AI/ML-BOM & Commercial Open-Core Foundations
- **First-Class Backend Infrastructure, Brokers, Datastores & Full EOL Radar (`internal/agent/backend_infra.go`, `internal/server/eol.go`)**:
  - Passive zero-CGO detection & exact version extraction for **Apache Kafka** (KRaft, Connect, Schema Registry), **ZooKeeper**, **RabbitMQ** (version + Erlang OTP), **ActiveMQ/Artemis**, **Redpanda**, **NATS**, **Apache Pulsar**, **Elasticsearch**, **OpenSearch**, **ClickHouse**, **Cassandra**, **Valkey**, **Memcached**, **etcd**, **Traefik**, **Kong**, **Caddy**, **Varnish**, **HashiCorp Vault**, **Consul**, **Keycloak**, **Jenkins**, **Apache Spark / Flink**, and **Prometheus / Grafana / OTel Collector**.
  - Added 30 backend infrastructure EOL lifecycles (`endoflife.date` parity) + optional live background refresh (`--eol-sync-interval`) with offline-first fallback, plus passive backend hardening checks (`kafka-plaintext`, `search-unauthenticated`, `infra-control-exposed`).
- **True In-Memory Loaded Reachability (`internal/agent/reachability.go`)**:
  - Passively inspects Linux `/proc/<pid>/maps` & `/proc/<pid>/fd` (read-only, bounded) to stamp `karon:loaded_in_memory=true` on CycloneDX components actually loaded in live process memory, persisted in SQLite & PostgreSQL 16 and surfaced via **`CONFIRMED LOADED`** badges and a **`Loaded in Memory`** filter on Vulnerabilities to cut CVE noise.
- **AI / LLM & Shadow AI Discovery + CycloneDX 1.5 ML-BOM (`internal/agent/ai_runtime.go`)**:
  - Detects live AI inference servers & vector datastores (**Ollama**, **vLLM**, **NVIDIA Triton**, **HuggingFace TGI**, **llama.cpp**, **LiteLLM**, **Qdrant**, **Milvus**, **Weaviate**, **ChromaDB**), passively extracts served model IDs (`--model`, `.gguf`/`.safetensors`) & GPU bindings (`/dev/nvidia0`), emits CycloneDX 1.5 `machine-learning-model` components (`pkg:huggingface/...`, `pkg:generic/ml-model/...`), and flags unauthenticated LLM endpoints (`shadow-ai-exposed`) & unsafe Python pickle weights (`unsafe-ml-pickle`).
- **Agentless Managed Cloud Data Services & K8s Control-Plane EOL (`internal/agent/cloud_paas.go`, `internal/agent/k8s_mapper.go`)**:
  - Agentless discovery of **AWS RDS/Aurora, MSK, ElastiCache, EKS** (`--aws-paas`), **GCP Cloud SQL, Memorystore, GKE** (`--gcp-paas`), and **Azure Managed PostgreSQL, Cache for Redis, AKS** (`--azure-paas`), plus in-cluster Kubernetes `/version` control-plane EOL & system add-on (`ingress-nginx`, `coredns`, `cert-manager`) tagging.
- **SBOM Drift Diff Viewer & "Top-3 Fixes" Blast-Radius Impact Simulator (`internal/server/sbom_diff.go`, `internal/server/impact_simulator.go`)**:
  - Added `GET /api/v1/apps/{id}/sbom-diff` (side-by-side Added, Removed, and Version Bumps across sweeps in `AppDetailPage`) and `GET /api/v1/remediation/impact` (RBAC-scoped Top-N package upgrade simulator ranking KEVs eliminated, confirmed-loaded CVEs, and live Attack Paths broken with copyable upgrade commands in `VulnerabilitiesPage`).
- **Container Image Supply Chain Audit & Policy Gate**: Flags mutable `:latest`/untagged images (`mutable-image-tag`), unpinned `@sha256:` digests (`unpinned-image-digest`), and missing Cosign/SLSA/Kyverno verification annotations (`unsigned-container-image`) in Runtime Hardening & Policy Engine rule #8 (`no-mutable-container-tags`) with full SQLite + PostgreSQL 16 parity.
- **Real-Time Drift & Expiry Alerting + HA Scheduled Syncs**: Instant Slack/Teams/JSON webhook alerts for newly discovered Shadow IT, expiring TLS (`<= 14d`), and expiring agent mTLS (`<= 30d`) with per-fingerprint deduplication cooldowns (`--alert-cooldown`), plus `--dx-sync-interval` and `--servicenow-sync-interval` coordinated via PostgreSQL `pg_try_advisory_lock`.
- **Bidirectional ServiceNow CMDB Sync & Enterprise Connectors**: Pulls authoritative `team`/`owner`/`business_unit`/`criticality` back from ServiceNow CMDB and auto-resolves cleared KEV/TLS/posture incidents; adds **Microsoft Teams Adaptive Cards 1.4**, **Jira Remediation Epics** (embedding Renovate + Claude Code + Copilot fix prompts), and **PagerDuty Events API v2** KEV escalation — all wired into the **Integrations** console tab.
- **Deep Kubernetes Topology, Opt-In `conntrack` & Interactive Graph**: Resolves K8s ClusterIPs, Endpoints, and Ingress backends to backing apps (`internal/agent/k8s_mapper.go`), adds opt-in read-only Linux `--net-conntrack` short-lived flow capture (`internal/agent/net_conntrack.go`), and adds protocol filters, Attack Paths toggle, bidirectional BFS **Blast-Radius Focus**, and **SVG / 2× Retina PNG** diagram export in the console.
- **Multi-Tenant RLS, 1-Click Agent mTLS Enrollment, Multi-Enclave Federation & SCIM 2.0**: Pluggable `TenantResolver` + PostgreSQL 16 Row-Level Security (`--enable-postgres-rls`), short-lived SHA-256-hashed bootstrap tokens + zero-restart mTLS cert rotation (`--enroll-token`, `--enroll-ca-cert`), HMAC-SHA256-signed gzipped spoke-to-hub enclave rollups (`--hub-url`, `--hub-enclave-id`), RFC 7643/7644 SCIM 2.0 `/scim/v2/Users` & `/Groups` dynamic group-to-RBAC sync with instant `active=false` deprovisioning (`--scim-token`), automated Homebrew tap publisher, parameterized Playwright demo recorder (`make record-demo`), and nightly overhead/10k-host scale CI (`make bench-budget`).

## [1.2.1] — 2026-12-17
### Multi-Cloud, Kubernetes & Polyglot Field Hardening (Verified Live Across AWS, GCP/GKE, Azure & IBM Z)
All 9 fixes in `v1.2.1` were caught and verified against real multi-cloud infrastructure via the open-source OpenTofu testbed [`karon-sh/karon-cloud-lab`](https://github.com/karon-sh/karon-cloud-lab) (15 live hosts, 48 apps, 21 live runtimes, zero seeded demo data):
- **Fixed Kubernetes multi-pod `WORKDIR /app` SBOM collision** (`internal/agent/sbom.go`, `internal/server/db.go`): Scoped directory deduplication per application and container mount namespace (`/proc/<pid>/root<dir>` checked first on Linux) and stamped `karon:app` on extracted CycloneDX components so multiple pods sharing `/app` on the same K8s node each receive their own SBOMs and CVE attribution.
- **Fixed Kubernetes DaemonSet display hostname** (`internal/agent/osinfo.go`): Set `HostInfo.Hostname = NODE_NAME` when running as a K8s DaemonSet so the Hosts inventory shows actual Kubernetes node names instead of ephemeral `karon-agent-xxxxx` pod names.
- **Fixed JVM/Kotlin/Scala `/lib` classpath lockfile discovery** (`internal/agent/sbom.go`): Check parent directory for `pom.xml` and `gradle.lockfile` when `served_dir` resolves to a `/lib`, `/libs`, `/target`, `/build`, or `/dist` subdirectory.
- **Added native pure-Go AWS ambient credentials for `--aws-lambda-only`** (`internal/agent/aws_lambda.go`): Added zero-SDK EC2 IMDSv2, ECS Task Role, and EKS IRSA (`AssumeRoleWithWebIdentity`) credential resolution alongside static env credentials.
- **Hardened OSV.dev batch CVE enrichment** (`internal/server/cve.go`): Skip empty/generic PURLs, prioritize application ecosystems (`npm`, `PyPI`, `Maven`, `Go`, `NuGet`, `Cargo`, `Packagist`, `RubyGems`, `Hex`) ahead of OS distro package lists, reduce batch size to 100, and preserve partial matches when a later batch times out.
- **Added Windows cloud platform DMI detection & NuGet lockfile extraction** (`internal/agent/osinfo.go`, `internal/agent/windows.go`): Query Windows BIOS registry (`HKLM\HARDWARE\DESCRIPTION\System\BIOS`) so Windows EC2/GCE/Azure VMs report `aws`/`gcp`/`azure` instead of `bare-metal`, and extract `pkg:nuget/...` dependencies from `packages.lock.json`.
- **Published dual GHCR tags & cleaner Helm agent-only notes** (`.github/workflows/docker.yml`, `deploy/helm/karon/templates/NOTES.txt`): Publish both `:vX.Y.Z` and `:X.Y.Z` tags on GHCR, and display the target central `agent.serverUrl` when `server.enabled=false`.

## [1.2.0] — 2026-12-16
### Brand, Organization & Zero-Friction Distribution (`karon.sh`)
- Migrated repository, Go module (`github.com/karon-sh/karon`), GHCR container registry (`ghcr.io/karon-sh/*`), and Sigstore Cosign identities to the dedicated **`karon-sh`** GitHub organization.
- Configured custom apex domain **`https://karon.sh`** (`CNAME` + GitHub Pages root `/` + direct CDN hosting of `https://karon.sh/install.sh`, `https://karon.sh/install.ps1`, and `https://karon.sh/legacy-probe.sh`) and live console **`https://demo.karon.sh`**.
- Added automated **Cosign-signed OCI Helm Chart** publishing to `oci://ghcr.io/karon-sh/charts/karon` in `.github/workflows/docker.yml` (zero `git clone` Helm installs).
- Added reusable **Karon Pre-Deploy Policy Gate GitHub Action** (`.github/actions/policy-gate/action.yml`) with SHA-256 release binary verification.
- Added ready-to-mirror Homebrew tap formula (`deploy/homebrew/karon-agent.rb`), Apache-2.0 + DCO `CONTRIBUTING.md`, and Open Source (Apache-2.0) vs. Karon Cloud / Enterprise Self-Hosted edition positioning on the landing page.

## [1.1.0] — 2026-12-15
### Security Hardening (Red-Team Audit)
- **Eliminated Agent Local Privilege Escalation / Container Escape**: `execVersion` now enforces strict executable trust verification (`exec_trust_unix.go` / `exec_trust_windows.go`) — rejecting `/proc/<pid>/exe`, world/group-writable, setuid, and untrusted-path binaries, and preferring passive read-only binary inspection in `inspectSimpleService`.
- **Hardened Server Auth, RBAC & CSRF**:
  - Locked down `POST /api/v1/policies/evaluate-snapshot` (auth required whenever any auth mode is enabled, rate-limited, bounded via `ingestSem`, and batched O(1) KEV query replacing up to 50k per-component SQL queries).
  - Enforced strict privilege separation for `--read-api-key` (maps to read-only `security_auditor`, blocking admin mutations & `/api/v1/auth/me` team enumeration) and locked `GET /metrics` to `admin`/`security_auditor`/`read-api-key`.
  - Fixed fail-open VEX writes/deletes and enforced authenticated SSO email attribution on VEX author & SIEM audit actors.
  - Tightened CSRF checks (`same-site` blocked, never bypassed on `corsOrigin == "*"`, `Referer` fallback), restricted `X-Forwarded-For` trust to loopback/RFC1918 proxies, verified OIDC `email_verified`, and switched all outbound HTTP clients (`webhook`, `integrations`, `otlp`, `remediation`, `auth`) to SSRF/IMDS-hardened `newSafeOutboundHTTPClient` (blocking `169.254.0.0/16`, `fe80::/10`, and cross-origin secret-leaking redirects).
  - Neutralized CSV formula injection in `/api/v1/export/inventory.csv`, escaped Backstage YAML values, capped OSV.dev response sizes, failed fast on invalid `--rbac-file`/`--policy-file`/partial OIDC/partial TLS flags, and added `private, no-store` on `/api/v1/renovate-preset.json`.
- **Hardened Agent Secret Redaction & Provenance**: Expanded CLI redaction to catch prefixed space-separated flags (`--zosmf-password`, `--oidc-client-secret`), quoted multi-word secrets, short flags (`-p`/`-a`/`-u`), password/token-only URLs, query SAS `?sig=`, API headers, and raw JWT/AWS/GitHub/Slack/GCP/PEM tokens; sanitized Git repo URLs (queries/SCP credentials).

### PostgreSQL Parity, Agent Reliability & Packaging
- **Fixed PostgreSQL 16 `ListApps` subquery alias** (`db.go`), serialized PostgreSQL `migrate()` DDL with `pg_advisory_lock`, fixed `FilterLicensesForAccess` SQL column typo (`license_id`), fixed `FilterSearchForAccess` CVE visibility for `team_member`, fixed `FilterVulnerabilitiesForAccess` VEX recomputation, and fixed `FilterServiceNowPreviewForAccess` correlation matching.
- **Fixed K8s & Enterprise Agent Edge Cases**:
  - Reloaded K8s projected ServiceAccount tokens on every `Refresh()` (preventing 1h 401 expiry) + IPv6 `net.JoinHostPort`; mounted host `/etc/os-release` (`KARON_HOST_ETC=/host/etc`) and keyed DaemonSet `MachineID`/`AgentID` by `NODE_NAME` so Alpine agent packages never bleed into host OS inventory and pod restarts never create duplicate host records.
  - Preserved `HTTPS_PROXY`/`HTTP_PROXY`/`NO_PROXY` across all agent HTTP clients; evicted permanent 4xx spool payloads; capped `/proc/<pid>/maps` reads (8 MiB) & frontend walks (4,000 entries) with FIFO hang protection; added per-port bind exposure posture checks; added GCP pagination + digest-pinned PURLs; fixed Windows IPv6 IIS regex & AIX `oslevel` timeout; expanded `${ENV_VAR}` across all remote targets.
  - Fixed Helm chart default `clientCaKey: ""` (eliminating crashloop on standard TLS secrets) + auto `https://` agent URL; fixed K8s server PVC `fsGroup: 10001` & DaemonSet ClusterRole; added `.deb`/`.rpm` `postinstall.sh` creating `karon` user + `StateDirectory=karon`; fixed PowerShell TLS 1.2 + `icacls` permissions; fixed AIX/POSIX `karon-legacy-probe.sh`.

### Web Console UX & Reliability
- Fixed infinite API retry loop on App Detail `remediation` & `autofix` error states (added manual Retry buttons), wired header `Refresh` & `Sync CVEs` to refresh ALL 15 tabs + Connected Agents, cleared cached state on logout, and added mobile RBAC Role Preview controls.
- Wired live **OpenVEX Revoke** (`DELETE /api/v1/vex/{id}`) and existing-statement pre-population in Vulnerabilities tab, added 200/page pagination + all 9 missing ecosystems in Libraries (SBOM), fixed SIEM tamper-alert badge (`TAMPER ALERT · Chain Broken`), fixed Landing Page Pillar 02 link (`map`), fixed `LegacyRadarPage` unknown-EOL display, wired `agent.appName` + Esc/backdrop close in `OnboardModal`, and aligned Engineering Docs with live backend behavior.

## [1.0.1] — 2026-12-15
### Security & Hardening
- Cleared all `web/` devDependency advisories (`npm audit`: **0 vulnerabilities** via Vitest 5 upgrade), bumped CI & release builds to patched Go `1.27.x` (`govulncheck`: **0 vulnerabilities** across stdlib and all modules), and added `govulncheck ./...` + `npm audit --audit-level=high` continuous self-scanning to GitHub Actions CI.
- Added defense-in-depth browser CSRF protection (`Origin` / `Sec-Fetch-Site`) on cookie-authenticated mutating API endpoints (`POST`/`PUT`/`PATCH`/`DELETE`).
- Added bounded per-IP token-bucket rate limiting on `/api/v1/search`, `/api/v1/mcp`, and `/auth/*/login`, plus a bounded concurrent snapshot ingest semaphore (`HTTP 429 Retry-After: 2`).
- Added explicit 3-second `context.WithTimeout` deadlines to macOS `osinfo.go` subprocess probes.
- Added CISO/InfoSec root documentation: `SECURITY.md`, `CHANGELOG.md`, and `docs/EXECUTIVE_BRIEF.md`.

### Integrations & Observability
- Made ServiceNow Table API sync **100% idempotent** (`GET` lookup by `correlation_id` → `PATCH` update in place, eliminating duplicate CMDB CIs and duplicate incidents across repeated syncs).
- Added first-class server-side **DX (`getdx.com`)** catalog sync (`POST /api/v1/integrations/dx/sync`, `KARON_DX_API_TOKEN`, `KARON_DX_API_URL`) and Console UI trigger.
- Added ready-to-import Grafana Prometheus dashboard (`deploy/grafana/karon-dashboard.json`).
- Wired live OpenTelemetry OTLP/HTTP export, native DX sync, and 2x idempotent ServiceNow verification into `testenv/mock-prod`.

### Performance & Quality
- Added **2,500-host / 25,000-component** enterprise scale benchmarks (`ListApps` 37 ms, `GlobalSearch` 44 ms, `Overview` 70 ms) and automated 500-host latency SLA assertions.
- Expanded Playwright real-browser Chromium E2E suite to sweep **all 15 Console tabs** with zero console/page errors, and increased Go unit test coverage across `internal/model`, `internal/version`, `internal/server`, and `internal/agent`.

## [1.0.0] — 2026-12-15
### Production GA Release
- **Non-root, pinned containers**: `alpine:3.22`, pinned `anchore/grype:v0.122.1` & `syft:v1.18.1`, non-root `USER 10001:10001`, native Docker `HEALTHCHECK`.
- **PostgreSQL Multi-Replica HA**: Session-pinned `pg_try_advisory_lock` for singleton background jobs, tracked `schema_migrations`, and consistent SQLite hot backups (`--backup`).
- **Zero-Config Kubernetes DaemonSet Auto-Attribution**: `/proc/<pid>/cgroup` container IDs joined with node-scoped Pod labels & `@sha256:` image digests + minimal read-only RBAC in Helm chart.
- **Provider-Agnostic OIDC Discovery SSO**: Support for Google Workspace, Microsoft Entra ID, Okta, Keycloak, and Auth0 via `--oidc-issuer`.
- **Connected Agent Fleet Health & mTLS Cert Expiry Radar**: `GET /api/v1/agents`, `karon_agents_*` Prometheus gauges, and live X.509 client-cert expiry alerts in the Console.
- **OpenTelemetry OTLP/HTTP Metrics Exporter**: Zero-dependency `--otlp-endpoint` push for Datadog, Dynatrace, New Relic, and Grafana Cloud.
- **Agent Resilience & Native Packaging**: Jittered exponential backoff + bounded local disk spool (`KARON_SPOOL_DIR`), native Windows Service SCM (`KaronAgent`), `.deb`/`.rpm` Linux packages, Cosign-signed CycloneDX 1.5 release SBOM, Vite lazy code-splitting, Playwright browser E2E, and CI Docker Compose `mock-prod-smoke`.

## [0.9.0] — 2026-12-15
- Org-wide Mend Renovate preset (`/api/v1/renovate-preset.json`), built-in read-only MCP Server (`POST /api/v1/mcp` & `--mcp-stdio`), server-side mTLS agent auth, SHA-256 hash-chained SIEM audit stream, fuzz targets, and 19-container local `mock-prod` estate.

## [0.8.0] — 2026-12-15
- Per-app Mend Renovate configs, Claude Code & GitHub Copilot fix kits, and cross-team RBAC / HTTP security header hardening.

## [0.7.0] — 2026-12-14
- Live Service Dependency & Attack-Path Graph, Passive Runtime Hardening Audit, OpenVEX v0.2.0 triage, Slack digests, ServiceNow CMDB/Incident integration, Pre-Deploy CI image gate, Boardroom HTML/PDF briefing, and YAML RBAC.
