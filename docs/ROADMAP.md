# Karon Product Roadmap & Prioritized Backlog

Karon is developed under the **Apache-2.0** license with a strict commitment to zero-risk read-only discovery (`<10 MiB RAM`, zero-CGO, `GOMAXPROCS(1)`), standard CycloneDX 1.5/1.6 SBOM/ML-BOM/CBOM intelligence, and air-gapped enterprise deployability.

> For granular Founder & Engineering task tracking, see [`docs/BACKLOG.md`](./BACKLOG.md).

---

## Shipped (`v2.3.0` Released - All 6 Community Runtime Capabilities, 9/10 Live-Verified Integrations & 17 Cosign-Signed Assets)

`v2.3.0` is LIVE & SIGNED (17 Cosign-signed assets on GitHub Release `v2.3.0`, GHCR `2.3.0`, OCI Helm chart `2.3.0`, QA-approved in `docs/qa/v2.3.0-audit.md`), shipping all 6 community-sourced Apache-2.0 Open-Core capabilities (`@elvismei627`, `@Killa_RunaX`, `@appseclab`, `@ironfisto`, `@Auqib92`, `@MrDineshPatro`) and 9/10 live-verified integrations with AI-voiced proof videos (only ServiceNow PDI remains paused externally by ServiceNow for holiday maintenance).

- [x] **Signed `v2.3.0` Release**: Published live with 17 Cosign-signed release assets (cross-platform static binaries, packages, GHCR `2.3.0` images, OCI Helm chart `2.3.0`, and CycloneDX 1.5 SBOM).

- [x] **Entrypoint-to-Symbol Static Reachability (Pure-JS, Python & Go - `@elvismei627` feedback)**: Bounded, read-only entrypoint import-graph traversal (`internal/agent/reachability_static.go`) stamping `karon:statically_imported=true` and `karon:reachability_evidence=entrypoint_import_graph` on imported pure-JS `node_modules`, pure-Python packages, and Go `debug/buildinfo` + AST modules that close file descriptors after startup.
- [x] **Live VRAM-Loaded AI Model Probing (`--probe-ai-vram` - `@Killa_RunaX` feedback)**: Opt-in, strictly read-only loopback inspection (`internal/agent/ai_vram_probe.go`) of Ollama (`/api/ps`) and vLLM/TGI/LiteLLM (`/v1/models`) protected by a loopback-only SSRF guard and 256 KiB / 1.5s caps, stamping actively serving CycloneDX ML-BOM models with `karon:serving_now=true`.
- [x] **Post-Quantum FFI / `liboqs` Runtime CBOM Detection (`@appseclab` feedback)**: Read-only `/proc/<pid>/maps`, ELF `DT_NEEDED`, and lockfile FFI wrapper detection (`internal/agent/cbom_pqc_ffi.go`, `internal/server/cbom.go`, `internal/server/cbom_classify.go`) covering `liboqs.so`, `oqsprovider.so`, `liboqs-python`, `oqs-rs`, and `pqcrypto` to emit CycloneDX 1.6 `cryptographic-asset` entries (`karon:pqc_provider=liboqs`, `ML-KEM,ML-DSA`).
- [x] **IPv6 IMDS (`fd00:ec2::254`) & ECS Task Metadata (`169.254.170.2`) Socket Detection (`@ironfisto` feedback)**: Passive `/proc/net/tcp6` (little-endian and `s390x` big-endian) and conntrack posture checks (`internal/agent/posture_imds.go`) raising `ipv6-imds-egress` and `ecs-task-metadata-egress` findings for unexpected metadata-service egress.
- [x] **Negotiated TLS Key-Exchange, Trust-Anchor Chain, East-West Hop & Fallback Verification (`@Auqib92` feedback)**: Read-only TLS 1.3 handshake and CycloneDX 1.6 CBOM enrichment (`internal/agent/tls_cbom_probe.go`, `internal/agent/tls_cbom_emit.go`, `internal/server/cbom_tls_enrich.go`) recording `X25519MLKEM768` hybrid PQC vs. classical key exchange, verifying full `PeerCertificates` chains against trust anchors, testing opt-in legacy fallback paths (`--probe-tls-fallback`), enforcing strict IMDS/public-IP SSRF guards for east-west service hops, and preserving zero DB migrations.
- [x] **Linux `sshd` Effective-Config Completeness (`@MrDineshPatro` feedback)**: Pure-Go, zero-subprocess (`sshd -T` never invoked) effective-config auditing (`internal/agent/deep_hardening_sshd.go`) covering `sshd -o Key=Value` CLI overrides from `/proc/<pid>/cmdline`, upstream OpenSSH implicit `PasswordAuthentication yes`, `PermitEmptyPasswords`/`KbdInteractiveAuthentication`/`ChallengeResponseAuthentication`, and high-risk conditional `Match` blocks (`Match User root`, `Match Address 0.0.0.0/0`).
- [x] **9/10 Live-Verified Integrations + AI-Voiced Proof Videos** *(only ServiceNow PDI remains paused externally by ServiceNow for holiday maintenance)*:
  - **Slack Interactive SOC & Fix Bot**: Live verified in `karon-ops.slack.com` / `#karon-secops` and wired to `https://demo.karon.sh` (`karon-slack-fix-bot-1080p.mp4`).
  - **Atlassian Jira Cloud v3**: Live verified on `https://karon-ops.atlassian.net` with `/rest/api/3/search/jql`, team-managed `"Task"` fallback, and 0 duplicates across 17 Epics (`internal/server/connectors.go`, `karon-jira-proof-1080p.mp4`).
  - **PagerDuty EU Events API v2**: Live verified on `https://karon.eu.pagerduty.com` with 6 P1 CISA KEV incidents and clean dedup (`karon-pagerduty-proof-1080p.mp4`).
  - **GitHub Code Scanning SARIF 2.1.0**: Dogfooded live via `.github/workflows/karon-sarif.yml` (`GET /api/v1/sarif`, `GET /api/v1/apps/{id}/sarif`, `internal/server/sarif.go`, `karon-github-sarif-proof-1080p.mp4`).
  - **Linear GraphQL Issue Sync**: Live verified on `https://linear.app/karon-ops` via zero-dependency GraphQL `POST /api/v1/integrations/linear/sync` (`internal/server/linear_sync.go`, 17 issues with 0 duplicates, `karon-linear-proof-1080p.mp4`).
  - **Grafana 11 + Prometheus `/metrics`**: Live verified with `prom/prometheus` + `grafana/grafana:11.4.0` scraping 28 live series across all 25 metric families after fixing 16 dual `instant`+`range` targets in [`deploy/grafana/karon-dashboard.json`](../deploy/grafana/karon-dashboard.json) (`karon-grafana-proof-1080p.mp4`).
  - **OWASP Dependency-Track `4.14.8`**: Live verified with `19/19` CycloneDX 1.6 projects synced and indexed cleanly (`karon:serving_now=true`, `karon:source_dir`, `karon:quantum_status`) after SPDX license and `cryptographic-asset` normalization fixes in `internal/model/types.go` and `internal/server/oss_appsec_sync.go` (`karon-dtrack-proof-1080p.mp4`).
  - **OWASP DefectDojo `3.6.300`**: Live verified in Docker via `POST /api/v1/integrations/defectdojo/sync` -> `/api/v2/import-scan/` with `20/20` SARIF 2.1.0 findings imported cleanly (`6` Critical, `11` High, `3` Medium, including `CONFIRMED LOADED` Log4Shell `CVE-2021-44228` with `karon-runtime` tags and served paths; `karon-defectdojo-proof-1080p.mp4`).
  - **Backstage Live Entity Card Plugin (`@karon-sh/backstage-plugin-karon`)**: Shipped under `deploy/backstage-plugin/` with `EntityKaronRuntimeCard`, read-only Backstage proxy config, `karon.io/app-id` annotation wiring (`node --test` 5/5 passing), and live-verified against `karon-server` surfacing live CISA KEVs, EOL runtimes, OTel attack paths, and `catalog-info.yaml` (`karon-backstage-proof-1080p.mp4`).

---

## Shipped (`v2.2.0` Released - 10k-Host Enterprise Scale Rollups, OTel Correlation & 17 Cosign-Signed Assets)

- [x] **Signed `v2.2.0` Release**: Published live with 17 Cosign-signed release assets (cross-platform static binaries, packages, GHCR images, OCI Helm chart, and CycloneDX 1.5 SBOM).
- [x] **10,000-Host Live PostgreSQL 16 Stress & Materialized Rollups**: Materialized tenant-scoped summary rollups (`fleet_overview_rollups`, `app_summary_rollups`, `topology_rollups`, enabled by default via `--enable-materialized-rollups` / `KARON_ENABLE_MATERIALIZED_ROLLUPS=true`), admin controls (`GET/POST /api/v1/admin/rollups/{status,refresh}`), composite tenant-scoped indexes, PgBouncer transaction-pooling bundle (`deploy/pgbouncer/pgbouncer.ini` + `deploy/pgbouncer/README.md`, compatible with PostgreSQL 16 RLS `SET LOCAL app.current_tenant`), and `make bench-scale` (`KARON_RUN_10K_SCALE_TEST=1`) verifying 10,000-host / 250,000-SBOM-component latency far below the `< 150 ms` p99 SLA (`GetOverview` `p99 = 71.9 µs`, `ListApps` `p99 = 1.29 ms`, `GetServiceTopology` `p99 = 901.6 µs`).
- [x] **OpenTelemetry Service & Request-Rate Correlation**: Optional lightweight OTel telemetry ingestion (`POST /api/v1/otel/metrics` accepting standard OTLP/HTTP JSON `resourceMetrics` or concise Karon JSON batches, plus RBAC-scoped `GET /api/v1/otel/services` with `--otel-metrics-ttl=1h`) correlating live RPS, error rate, and p95 latency onto `TopologyNode` / `AttackPath` so internet-exposed high-traffic services automatically rank ahead of idle endpoints, surfaced with live Topology UI traffic badges and verified via `./scripts/test-otel-correlation.sh`.

---

## Shipped (`v2.1.0` — Air-Gapped Intel, Guardrailed AI Bots, Deep Hardening & Time-Travel)

- **Air-Gapped Offline Vulnerability & EOL Intel Bundles**: Ed25519-signed gzipped offline intel bundles (`--intel-keygen`, `--export-intel-bundle`, `--import-intel-bundle`, `--import-intel-only`, `--offline`, plus admin APIs `/api/v1/admin/intel-bundle/{status,import,export}`) packaging OSV advisories, CISA KEV, EPSS baselines, and `endoflife.date` lifecycles for zero-internet banking CDE, defense, and mainframe enclaves.
- **Custom Regulatory Compliance Frameworks via YAML (`--compliance-file`)**: Fail-fast custom YAML compliance control packs (`KARON_COMPLIANCE_FILE`, `GET /api/v1/compliance/frameworks`) enabling **UK FCA / PRA Operational Resilience**, **SOC 2 Type II**, and **FedRAMP Moderate** alongside built-in EU DORA, PCI-DSS 4.0, ISO 27001, and NIS2.
- **MCP Server `v2.0.0` Runtime-Truth Tool Expansion**: Expanded Karon's built-in read-only MCP server (`POST /api/v1/mcp` & `--mcp-stdio`) to **14 strictly read-only, RBAC-scoped, sanitized tools**, adding `karon_get_top_fixes`, `karon_get_loaded_cves`, `karon_get_sbom_diff`, and `karon_get_ai_mlbom` (plus `karon_get_cbom_summary`, `karon_get_ai_radar`, and `karon_list_campaigns`).
- **Guardrailed Autonomous Remediation PR Bot (GitHub & GitLab)**: `POST /api/v1/remediation/pr` turns Top-3 Fixes and App Detail Fix Kits into deterministic manifest/Dockerfile/Renovate PRs (dry-run diff preview or live PR) with opt-in BYO-LLM / local Ollama migration notes (`KARON_LLM_*`), fail-closed `KARON_PR_BOT_ALLOWED_REPOS` allowlists, per-repo open-PR caps & cooldowns, embedded `karon-agent --scan-image` CI verification commands, idempotent `karon/fix-*` branches, and strict human-merge-only governance (see [PRD](./specs/ai-remediation-bots.md)).
- **Interactive Zero-Day SOC Responder Bot (Slack & Microsoft Teams)**: Two-way signed webhook bot (`/api/v1/bots/slack/{events,commands,interactions,test-alert}`, `/api/v1/bots/teams/events`, `/api/v1/bots/status`) enforcing HMAC-SHA256 + 5-min replay protection and fail-closed channel-to-team RBAC (`KARON_SOC_BOT_CHANNEL_SCOPES`), 3-bucket Noise-vs-Signal triage (`CONFIRMED LOADED + Attack Path` vs. `Active In-Memory` vs. `On-Disk Only`), interactive Block Kit buttons (**Preview Fix PR**, **Open Fix PR**, **Draft OpenVEX**, **Draft Incident**), proactive `CONFIRMED LOADED` KEV alerts, and MS Teams Adaptive Cards 1.4 (see [`docs/SLACK_SETUP.md`](./SLACK_SETUP.md)).
- **Draft-Only OpenVEX & Compliance Triage Assistant**: `/api/v1/vex/drafts/*` and `GET /api/v1/compliance/draft-notes` propose runtime-evidenced `not_affected` OpenVEX drafts for continuously unloaded CVEs (`--vex-draft-min-days=7`, `--vex-draft-min-snapshots=3`) and deterministic regulatory gap notes — strictly fail-closed in an isolated `vex_drafts` table (zero suppression until explicit human AppSec approval; `CONFIRMED LOADED` CVEs rejected with `409 Conflict`).
- **Windows IIS & Linux Service Deep Hardening Checks**: Strictly read-only passive posture checks (`internal/agent/deep_hardening.go`) covering Windows IIS (`iis-custom-errors-off`, `iis-elevated-apppool`, `iis-weak-tls-schannel` — skipping `<connectionStrings>`, `<appSettings>`, and AppPool passwords) and Linux services (`linux-sshd-weak-config`, `linux-systemd-hardening`).
- **Historical Fleet Snapshot Time-Travel & Executive Diff**: `GET /api/v1/briefing/diff` (JSON, print-to-PDF HTML, and CSV) comparing org hygiene, KEVs, EOL counts, and attack paths across `Last 7d`, `Last 30d`, or custom date ranges inside Scorecards & Boardroom Briefings.

---

## Shipped (`v1.3.0` – `v2.0.1` — Runtime Reachability, AI ML-BOM, Infra Brokers & Autonomous Ops)

- **In-Memory Loaded Reachability (`CONFIRMED LOADED`)**: Passive Linux `/proc/<pid>/maps` and `/proc/<pid>/fd` verification separating actively loaded vulnerable libraries from on-disk noise.
- **SBOM Drift Diff Viewer & "Top-3 Fixes" Blast-Radius Impact Simulator**: Side-by-side Added/Removed/Upgraded CycloneDX diffs (`GET /api/v1/apps/{id}/sbom-diff`) and RBAC-scoped `GET /api/v1/remediation/impact` ranking upgrades by CISA KEVs eliminated, `CONFIRMED LOADED` CVEs removed, and live Attack Paths broken.
- **AI/LLM Shadow AI Radar, CycloneDX 1.5 ML-BOM & Managed Cloud PaaS**: Discovery of Ollama, vLLM, Triton, TGI, llama.cpp, LiteLLM, vector DBs (Qdrant/Milvus/Weaviate/ChromaDB), `shadow-ai-exposed` / `unsafe-ml-pickle` posture findings, plus agentless AWS/GCP/Azure managed PaaS (`--aws-paas`, `--gcp-paas`, `--azure-paas`) and Kubernetes `/version` EOL.
- **First-Class Backend Infrastructure, Brokers & 30-Product EOL Radar**: Passive detectors & hardening rules (`kafka-plaintext`, `search-unauthenticated`, `infra-control-exposed`) for Kafka, ZooKeeper, RabbitMQ, ActiveMQ, Redpanda, NATS, Pulsar, Elasticsearch, OpenSearch, ClickHouse, Cassandra, Valkey, Memcached, etcd, Traefik, Kong, Caddy, Varnish, Vault, Consul, Keycloak, Jenkins, Spark/Flink, Prometheus/Grafana/OTel + live `endoflife.date` catalog sync (`--eol-sync-interval`).
- **Autonomous Ops, Enterprise Federation, Connectors & Commercial Open-Core Foundations**:
  - Bidirectional **ServiceNow CMDB** pull/upsert & auto-close verification (`--servicenow-sync-interval`) and HA advisory-locked scheduled **GetDX** sync (`--dx-sync-interval`).
  - **Multi-Enclave Hub-and-Spoke Federation** (`POST /api/v1/federation/rollup`, `--hub-url`, `--hub-signing-secret`), **1-Click Agent mTLS Enrollment & Automated Cert Rotation** (`/api/v1/enrollment/*`), **SCIM 2.0** dynamic RBAC sync (`/scim/v2/*`), and **PostgreSQL 16 Row-Level Security (RLS)** tenant isolation (`--enable-postgres-rls`).
  - **Container Image Supply-Chain Checks & Policy #8**, real-time KEV/shadow/TLS/mTLS drift alerts (`--alert-cooldown`), **Jira Epics**, **PagerDuty Events API v2**, **MS Teams Adaptive Cards 1.4**, K8s `Service`/`Ingress` + `--net-conntrack` topology, and enriched `v2.0.1` demo seed + clean-box guide CI.

---

## Shipped (`v1.0.0` – `v1.2.1` — Core Platform, Multi-Cloud Proof & Hardening)

- **`karon.sh` Launch, Live 3-Cloud + Mainframe Proof & Distribution (`v1.2.0` – `v1.2.1`)**: Dedicated `github.com/karon-sh/karon` org, `https://karon.sh` + `https://demo.karon.sh`, Cosign-signed binaries/images/OCI Helm chart + SBOM, Homebrew tap, reusable GitHub Action (`policy-gate`), and live multi-cloud + IBM Z `s390x` / z/OS 2.4 verification lab (`karon-sh/karon-cloud-lab`).
- **Red-Team Security, Agent LPE Elimination & Production GA (`v1.0.0` – `v1.1.0`)**: Executable trust verification (`exec_trust_unix.go`), strict SSRF/IMDS & redirect blocking, read-only `--read-api-key` separation, fail-closed VEX/RBAC/CSRF controls, PostgreSQL 16 multi-replica HA, native Go fuzzing (`make fuzz`), non-root `UID 10001` containers, mTLS agent auth, SHA-256 hash-chained SIEM audit log, OTLP/HTTP export, Grafana dashboard, OIDC Discovery SSO, CycloneDX 1.5 SBOMs, OSV.dev + Grype + KEV + EPSS + OpenVEX, Mend Renovate org preset, and DORA/PCI-DSS 4.0/ISO 27001/NIS2 compliance packs.

---

## Prioritized Backlog (Open Core & Karon Cloud)

### Apache-2.0 Open Core (`v2.4.0` Horizon)

1. **Linux Landlock LSM Read-Only Filesystem Scoping for `karon-agent` (`@_sumeetc` feedback)**
   - Enforce opt-in / default-safe Linux 5.13+ Landlock kernel path rules inside `karon-agent` (`CGO_ENABLED=0` pure-Go syscalls) so the kernel itself blocks reading `~/.ssh`, `~/.aws`, `/etc/shadow`, and `.env` files even if a manifest/SBOM parser were ever compromised, complementing existing mTLS egress pinning and on-host redaction.
2. **Remaining Live Integration Verification (ServiceNow PDI)**
   - Complete live ServiceNow Personal Developer Instance (`cmdb_ci_appl` + Incident auto-resolve) verification and AI-voiced proof video once `developer.servicenow.com` reopens free PDI provisioning after holiday maintenance (9/10 Part 1B integrations are live-verified).

### Karon Cloud (Founder Gate Required)

1. **Karon Cloud Private SaaS Control Plane (`karon-sh/karon-cloud` - Founder Gate Required)**
   - Thin commercial SaaS control plane importing `github.com/karon-sh/karon/internal/server` with PostgreSQL 16 RLS tenant isolation, KMS-backed per-tenant PKI, org onboarding, and Stripe metering (zero OSS forks).
2. **Managed Autonomous Remediation & Continuous Triage Workers (`karon-sh/karon-cloud` - Founder Gate Required)**
   - Multi-repo PR orchestration with automated CI/test verification loops, org-wide bot budgets & approval policies, and scheduled continuous OpenVEX/compliance drafting backed by tamper-evident WORM evidence vaults (see [`docs/specs/ai-remediation-bots.md`](./specs/ai-remediation-bots.md)).
