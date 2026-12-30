# Karon Product Roadmap & Prioritized Backlog

Karon is developed under the **Apache-2.0** license with a strict commitment to zero-risk read-only discovery (`<10 MiB RAM`, zero-CGO, `GOMAXPROCS(1)`), standard CycloneDX 1.5/1.6 SBOM/ML-BOM/CBOM intelligence, and air-gapped enterprise deployability.

> For granular Founder & Engineering task tracking, see [`docs/BACKLOG.md`](./BACKLOG.md).

---

## Shipped (`v2.2.0` — 10k-Host Enterprise Scale Rollups & OpenTelemetry Traffic Correlation)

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

## Prioritized Backlog (Karon Cloud — Founder Gate Required)

1. **Karon Cloud Private SaaS Control Plane (`karon-sh/karon-cloud` — Founder Gate Required)**
   - Thin commercial SaaS control plane importing `github.com/karon-sh/karon/internal/server` with PostgreSQL 16 RLS tenant isolation, KMS-backed per-tenant PKI, org onboarding, and Stripe metering (zero OSS forks).
2. **Managed Autonomous Remediation & Continuous Triage Workers (`karon-sh/karon-cloud` — Founder Gate Required)**
   - Multi-repo PR orchestration with automated CI/test verification loops, org-wide bot budgets & approval policies, and scheduled continuous OpenVEX/compliance drafting backed by tamper-evident WORM evidence vaults (see [`docs/specs/ai-remediation-bots.md`](./specs/ai-remediation-bots.md)).
