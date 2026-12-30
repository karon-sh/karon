# Multi-Cloud, Serverless & Hybrid Deployment Guide

Karon is designed to map **your entire estate into a single inventory** — whether a workload runs in AWS, GCP, Azure, Kubernetes, VMware, bare metal, IBM AIX, or IBM Z mainframes.

All collectors (host daemons, Kubernetes DaemonSets, sidecars, agentless cloud/hypervisor/mainframe pollers, and ultra-legacy SSH probes) emit the **exact same gzipped `Snapshot` + CycloneDX 1.5 SBOM JSON** to `POST /api/v1/snapshots`.

---

## Public Container Images (GHCR)

Multi-arch (`linux/amd64` + `linux/arm64`) images are published automatically on every release and `main` build:

```bash
docker pull ghcr.io/karon-sh/karon-server:latest
docker pull ghcr.io/karon-sh/karon-agent:latest
```

---

## 1. Amazon Web Services (AWS)

| Compute Service | Recommended Karon Mode | How to Deploy |
| :--- | :--- | :--- |
| **Amazon EKS** | DaemonSet (`hostPID: true`) | `kubectl apply -f deploy/k8s/daemonset.yaml` ([Kubernetes Guide](./KUBERNETES.md)) |
| **ECS on EC2** | ECS `DAEMON` Service | Run `ghcr.io/karon-sh/karon-agent:latest` with `pidMode: host` across container instances. |
| **ECS Fargate / EKS Fargate** | Sidecar container | Sample: [`deploy/cloud/aws-ecs-fargate-sidecar.json`](../deploy/cloud/aws-ecs-fargate-sidecar.json) (`pidMode: task`). |
| **Amazon EC2** | Static Linux binary (`systemd` / `cron`) | Roll out via AWS Systems Manager (SSM Run Command), `scripts/install-agent.sh`, or `deploy/ansible/karon-agent.yml`. |
| **AWS Lambda** *(Serverless)* | **Agentless API Collector** *(built-in)* | Sample: [`deploy/cloud/aws-lambda-cronjob.yaml`](../deploy/cloud/aws-lambda-cronjob.yaml) — polls `lambda:ListFunctions` read-only across regions, catching EOL runtimes (`nodejs18.x`, `python3.8`, `dotnet6`), Layers, and `LastModified` age. |
| **AWS RDS / Aurora · MSK · ElastiCache · EKS** *(Managed PaaS)* | **Agentless SigV4 Collector** (`--aws-paas`) | `karon-agent --cloud-paas-only --aws-paas=eu-west-2 --once` — captures Postgres/MySQL/Kafka/Redis/Valkey/EKS engine versions, EOL status, public RDS exposure, and MSK plaintext listeners. |

### Running the Built-In AWS Lambda Collector

Grant a read-only IAM role/user `lambda:ListFunctions`, then run from any container, EC2 box, or Kubernetes CronJob:

```bash
docker run --rm \
  -e AWS_ACCESS_KEY_ID \
  -e AWS_SECRET_ACCESS_KEY \
  -e KARON_SERVER_URL="https://karon.internal:8080" \
  -e KARON_AWS_LAMBDA_REGIONS="eu-west-2,us-east-1" \
  -e KARON_AWS_LAMBDA_ONLY="true" \
  ghcr.io/karon-sh/karon-agent:latest --once
```

Or via CLI flags:
```bash
karon-agent --aws-lambda-only --aws-region=eu-west-2 \
  --server=https://karon.internal:8080 --app=aws-serverless --env=prod --once
```

---

## 2. Google Cloud Platform (GCP)

| Compute Service | Recommended Karon Mode | How to Deploy |
| :--- | :--- | :--- |
| **GKE Standard** | DaemonSet (`hostPID: true`) | `kubectl apply -f deploy/k8s/daemonset.yaml` ([Kubernetes Guide](./KUBERNETES.md)) |
| **GKE Autopilot** | Sidecar (`shareProcessNamespace: true`) | Add `ghcr.io/karon-sh/karon-agent:latest` sidecar to workload Pods. |
| **Compute Engine (GCE)** | Static binary (`systemd` / `cron`) | Install via GCE startup-script, OS Config VM Manager, or `deploy/ansible/karon-agent.yml`. |
| **Cloud Functions (v2) & Cloud Run** *(Serverless)* | **Agentless API Collector** *(built-in)* or sidecar | Sample: [`deploy/cloud/gcp-serverless-cronjob.yaml`](../deploy/cloud/gcp-serverless-cronjob.yaml) — automatically authenticates via GKE Workload Identity / GCE metadata server or `GCP_ACCESS_TOKEN`. |
| **Cloud SQL · Memorystore · GKE Control Plane** *(Managed PaaS)* | **Agentless REST Collector** (`--gcp-paas`) | `karon-agent --cloud-paas-only --gcp-paas=my-gcp-prod --gcp-region=europe-west2 --once` — discovers Postgres/MySQL/Redis & GKE master versions for Karon's EOL Radar. |

### Running the Built-In GCP Serverless Collector

Grant a read-only service account `roles/cloudfunctions.viewer` + `roles/run.viewer`:

```bash
# On GKE/GCE (uses Workload Identity / metadata server automatically):
karon-agent --gcp-only --gcp-project=my-gcp-project-prod --gcp-region=europe-west2 \
  --server=https://karon.internal:8080 --once

# Or from any workstation/CI via gcloud token:
docker run --rm \
  -e GCP_ACCESS_TOKEN="$(gcloud auth print-access-token)" \
  -e KARON_SERVER_URL="https://karon.internal:8080" \
  -e KARON_GCP_PROJECT="my-gcp-project-prod" \
  -e KARON_GCP_REGIONS="europe-west2,us-central1" \
  -e KARON_GCP_ONLY="true" \
  ghcr.io/karon-sh/karon-agent:latest --once
```

---

## 3. Microsoft Azure

| Compute Service | Recommended Karon Mode | How to Deploy |
| :--- | :--- | :--- |
| **Azure AKS** | DaemonSet (`hostPID: true`) | `kubectl apply -f deploy/k8s/daemonset.yaml` ([Kubernetes Guide](./KUBERNETES.md)) |
| **Azure VMs / VMSS** | Static binary (`systemd` / `cron`) | Deploy via Azure Custom Script Extension (`scripts/install-agent.sh`), cloud-init, or Ansible. |
| **Azure Container Apps** | Sidecar container | Sidecar snippet included in [`deploy/cloud/azure-functions-cronjob.yaml`](../deploy/cloud/azure-functions-cronjob.yaml). |
| **Azure Functions & App Service** *(Serverless)* | **Agentless ARM API Collector** *(built-in)* | Sample: [`deploy/cloud/azure-functions-cronjob.yaml`](../deploy/cloud/azure-functions-cronjob.yaml) — polls `Microsoft.Web/sites` using AKS Managed Identity IMDS (`169.254.169.254`) or `AZURE_ACCESS_TOKEN`, catching EOL `DOTNET-ISOLATED|6.0`, `NODE|18-lts`, `PYTHON|3.9`. |
| **Azure PostgreSQL · Cache for Redis · AKS** *(Managed PaaS)* | **Agentless ARM Collector** (`--azure-paas`) | `karon-agent --cloud-paas-only --azure-paas=<subscription-id> --once` — discovers managed database, cache, and AKS Kubernetes versions automatically. |

### Running the Built-In Azure Functions Collector

Grant a read-only Managed Identity / Service Principal `Reader` on the target subscription:

```bash
# On AKS / Azure VM (uses Azure IMDS Managed Identity automatically):
karon-agent --azure-only --azure-subscription=00001111-2222-3333-4444-555566667777 \
  --server=https://karon.internal:8080 --once

# Or from any workstation/CI via Azure CLI token:
docker run --rm \
  -e AZURE_ACCESS_TOKEN="$(az account get-access-token --query accessToken -o tsv)" \
  -e KARON_SERVER_URL="https://karon.internal:8080" \
  -e KARON_AZURE_SUBSCRIPTION_ID="00001111-2222-3333-4444-555566667777" \
  -e KARON_AZURE_ONLY="true" \
  ghcr.io/karon-sh/karon-agent:latest --once
```

---

## 4. VMware, Bare Metal, IBM AIX & IBM Z Mainframes

| Environment | Recommended Karon Mode | Command / Artifact |
| :--- | :--- | :--- |
| **VMware ESXi (6.0–8.0) & vCenter (6.5–8.0)** | **Agentless** read-only vSphere REST API | `karon-agent --vcenter-only --vcenter-url=https://vcenter...` (never install agents on ESXi!) |
| **RHEL 7/8/9, Oracle Linux 7/8/9, SLES 12/15, Ubuntu 18.04+** | Static zero-CGO binary (`systemd` / `cron` / Ansible) | `scripts/install-agent.sh` or `karon-agent-linux-{amd64,arm64,s390x,ppc64le}` |
| **Windows Server 2012–2025 & IIS** | Native static `.exe` (Scheduled Task / PowerShell) | `scripts/install-agent.ps1` or `karon-agent-windows-amd64.exe` (`w3wp.exe` + `applicationHost.config` + NuGet SBOM) |
| **VMware Golden Images** | Cloud-init / Packer | `deploy/vmware/cloud-init-karon.yaml`, `deploy/vmware/karon-vmware.pkr.hcl` |
| **IBM AIX 7.2 / 7.3 (`ppc64`)** | Native AIX binary (`oslevel -s` + `lslpp -Lc`) | `karon-agent-aix-ppc64` (`make build-aix`) |
| **IBM Z / LinuxONE / z/VM (`s390x`)** | Static `s390x` binary (`/proc/sysinfo` + ELF COBOL) | `karon-agent-linux-s390x` |
| **Classic IBM z/OS (CICS, COBOL, Db2, MQ)** | **Agentless** z/OSMF / Zowe REST API | `karon-agent --zosmf-only --zosmf-url=https://zosmf...:10443` |
| **Ultra-Legacy Kernel 2.6 (SLES 10, openSUSE 11.1, RHEL 5/6) & AIX 7.1** | **Agentless SSH** POSIX `/bin/sh` probe | `scripts/karon-legacy-probe.sh` |

---

## 5. Central `karon-server` Hosting & Production Configuration

- **Enterprise Production**: Run `ghcr.io/karon-sh/karon-server:latest` on a single internal VM, Docker host, or Kubernetes Deployment with `1 GiB` RAM, a persistent volume (`/data`), `KARON_ENABLE_GRYPE=true`, `KARON_API_KEY=<secret>`, and HTTPS/OIDC reverse proxy.
- **Public / Free Cloud Demo**: 1-click Docker deployment via [render.yaml](../render.yaml) (Render free tier, `KARON_ENABLE_GRYPE=false` to stay under 512 MiB RAM) or [fly.toml](../fly.toml).

### Production Environment Variables (`karon-server`)

| Env Var / Flag | Default | Purpose |
| :--- | :--- | :--- |
| `KARON_DB` / `--db` | `karon.db` | SQLite file path OR PostgreSQL DSN (`postgres://user:pass@host:5432/karon?sslmode=require`) for HA fleets (`deploy/docker-compose.postgres.yml`) |
| `KARON_LLM_API_KEY` / `KARON_LLM_ENDPOINT` | *(offline engine)* | Optional Gemini / OpenAI API key or local air-gapped Ollama endpoint for AI migration narratives (zero cmdlines/IPs sent) |
| `KARON_API_KEY` / `--api-key` | *(none)* | Required Bearer token for agent `POST /api/v1/snapshots` (constant-time compared) |
| `KARON_READ_API_KEY` / `--read-api-key` | *(none)* | Optional Bearer token guarding read APIs, `/metrics`, and manual CVE sync (`/healthz` stays open) |
| `KARON_GOOGLE_CLIENT_ID` / `KARON_GOOGLE_CLIENT_SECRET` | *(demo / open)* | Enable built-in Google Workspace OAuth2/OIDC SSO (`/auth/google/login`, HMAC-SHA256 HttpOnly cookie). Leave unset to keep zero-login Demo Mode |
| `KARON_GOOGLE_ALLOWED_DOMAINS` | *(any Google)* | Optional comma-separated allow-list of Google Workspace domains (e.g. `example.org,subsidiary.com`) |
| `KARON_GOOGLE_REDIRECT_URL` / `KARON_SESSION_SECRET` | *(auto)* | Explicit OAuth callback URL (`https://karon.example.org/auth/google/callback`) & 32-byte HMAC session signing secret |
| `KARON_CORS_ORIGIN` / `--cors-origin` | *(disabled)* | Explicit `Access-Control-Allow-Origin` header (empty = strict same-origin) |
| `KARON_WEBHOOK_URL` / `--webhook-url` | *(none)* | Slack / MS Teams / JSON webhook URL for deduplicated new `CRITICAL` & **CISA KEV** alerts |
| `KARON_POD_TTL` / `--pod-ttl` | `2h` | Auto-prune terminated ephemeral `kubernetes` / `docker` pods (`0` disables; disabled with `--seed-demo`) |
| `KARON_HOST_TTL` / `--host-ttl` | `72h` | Auto-prune decommissioned VMs / bare-metal hosts (`0` disables; disabled with `--seed-demo`) |
| `KARON_SNAPSHOT_RETENTION` / `--snapshot-retention` | `168h` | Historical snapshot retention (always keeps latest snapshot per app/host; identical SBOMs are SHA-256 deduplicated) |
| `KARON_ENABLE_GRYPE` / `--enable-grype` | `true` | Enable Anchore Grype distro/NVD matching alongside OSV.dev & CISA KEV |
| `KARON_ENABLE_MATERIALIZED_ROLLUPS` / `--enable-materialized-rollups` | `true` | Enable materialized fleet, application, and topology rollup tables (`fleet_overview_rollups`, `app_summary_rollups`, `topology_rollups`) for 10,000+ host fleets |
| `KARON_OTEL_METRICS_TTL` / `--otel-metrics-ttl` | `1h` | Staleness TTL for OpenTelemetry service request-rate/error metrics ingested via `POST /api/v1/otel/metrics` |

- **Observability**: Point Prometheus at `GET /metrics` (`karon_apps_total`, `karon_hosts_total`, `karon_eol_processes_total`, `karon_kev_vulnerabilities_total`, `karon_vulnerabilities_total{severity="..."}`, `karon_snapshots_ingested_total`).
- **Agent mTLS**: On `karon-agent`, configure `KARON_CA_CERT`, `KARON_CLIENT_CERT`, and `KARON_CLIENT_KEY` (or YAML `tls:`) for corporate PKI and mutual TLS.

---

## 6. 10,000-Host PostgreSQL 16, PgBouncer & Materialized Rollups (`v2.2.0`)

For enterprise fleets scaling from **1,000 to 10,000+ live hosts and 250,000+ deployed SBOM components**, Karon combines PostgreSQL 16, composite tenant-scoped indexes, materialized summary rollup tables, and PgBouncer transaction pooling to keep executive and topology dashboards sub-millisecond to low-millisecond.

### Materialized Rollups (`--enable-materialized-rollups`)

Materialized rollups are **enabled by default** (`--enable-materialized-rollups=true` / `KARON_ENABLE_MATERIALIZED_ROLLUPS=true`; set to `false` only if you need to force live SQL aggregation on every read):

- **Rollup Tables**: `fleet_overview_rollups`, `app_summary_rollups`, and `topology_rollups` store precomputed tenant-scoped views of `GetOverview`, `ListApps`, and `GetServiceTopology`.
- **Composite Indexes**: Automatically migrated on startup (`idx_components_tenant_app_purl`, `idx_components_tenant_purl`, `idx_service_edges_tenant_source_app`, `idx_security_findings_tenant_app_sev`, `idx_app_summary_rollups_filter`) to accelerate both rollup refreshes and filtered drill-downs.
- **O(1) Invalidation & Strong Consistency**: Snapshot ingestion, VEX changes, OTel metric updates, and CVE catalog refreshes flip `dirty = 1` in `O(1)` without blocking high-throughput ingestion. Subsequent reads atomically refresh stale rollups on demand, and time-sensitive expirations (VEX expiry or `--otel-metrics-ttl`) automatically invalidate cached payloads.
- **Admin Endpoints** (require `admin` RBAC role; refresh events are recorded to Karon's SHA-256 SIEM audit log):
  - `GET /api/v1/admin/rollups/status` — returns rollup readiness (`enabled`, `dirty`, `refreshed_at`, `app_rollup_count`, `overview_cached`, `topology_cached`).
  - `POST /api/v1/admin/rollups/refresh` — proactively warms all three rollup tables for the active tenant and reports `refresh_duration_ms`.

```bash
# Inspect rollup cache state
curl -fsS -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8080/api/v1/admin/rollups/status" | jq .

# Proactively warm rollups (e.g. after a bulk CVE/KEV catalog import)
curl -fsS -X POST -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8080/api/v1/admin/rollups/refresh" | jq '{app_rollup_count, refresh_duration_ms}'
```

### Verified 10,000-Host / 250,000-Component Benchmark Results

Run the reproducible 10k-host scale suite locally or in CI via `make bench-scale` (or `KARON_RUN_10K_SCALE_TEST=1 go test -v -run TestEnterpriseScale10kHostsLatencyBudget ./internal/server`, optionally pointing `KARON_TEST_POSTGRES_DSN` at a live PostgreSQL 16 instance):

| Query Path (10,000 Hosts · 250,000 SBOM Components · 200 Apps) | Verified `p99` Latency | Production SLA Budget | Status |
| :--- | :---: | :---: | :---: |
| **`GetOverview`** (`GET /api/v1/overview`) | **`71.9 µs`** | `< 150 ms` | Pass (`>2,000x` headroom) |
| **`ListApps`** (`GET /api/v1/apps`) | **`1.29 ms`** | `< 150 ms` | Pass (`>115x` headroom) |
| **`GetServiceTopology`** (`GET /api/v1/topology`) | **`901.6 µs`** | `< 150 ms` | Pass (`>165x` headroom) |

### PgBouncer Transaction Pooling & PostgreSQL 16 RLS Compatibility

When running multiple HA `karon-server` replicas behind a load balancer, place **PgBouncer in `transaction` pooling mode** in front of PostgreSQL 16 using the ready-to-use deployment bundle:

- Config template: [`deploy/pgbouncer/pgbouncer.ini`](../deploy/pgbouncer/pgbouncer.ini)
- Operational runbook & Compose/K8s wiring: [`deploy/pgbouncer/README.md`](../deploy/pgbouncer/README.md)

> **PostgreSQL 16 RLS Compatibility (`--enable-postgres-rls`)**: Karon executes PostgreSQL queries inside explicit transactions and scopes tenant identity using `SET LOCAL app.current_tenant = '<tenant_id>'`. Because `SET LOCAL` is automatically cleared by PostgreSQL at transaction `COMMIT` / `ROLLBACK`, `pool_mode = transaction` in PgBouncer is **100% safe and compatible** with PostgreSQL 16 Row-Level Security without risking cross-tenant session state leakage. (Keep a direct non-pooled DSN or `session`-pooled connection only for long-lived advisory locks if required by your pooler topology.)

### Recommended PostgreSQL 16 Production Sizing & Tuning (10,000 Hosts)

Target **4–8 vCPU**, **16–32 GiB RAM**, and NVMe/SSD storage (`>= 3,000 IOPS`, `100 GiB+` with 7-day snapshot retention). Apply the following baseline `postgresql.conf` settings (example tuned for a `16 GiB RAM` dedicated PostgreSQL 16 node):

| Parameter | Recommended Baseline (16 GiB RAM) | Rationale |
| :--- | :--- | :--- |
| `shared_buffers` | `4GB` *(25% of host RAM)* | Keeps hot `components`, `processes`, `component_vulnerabilities`, and rollup pages resident in memory |
| `effective_cache_size` | `12GB` *(75% of host RAM)* | Guides the PostgreSQL planner to favor composite index scans over sequential scans |
| `work_mem` | `32MB` *(16–64MB under PgBouncer)* | Accelerates `GROUP BY` / `DISTINCT` aggregations during rollup refresh without spilling temp files to disk |
| `autovacuum_vacuum_scale_factor` | `0.05` *(down from default `0.20`)* | Reclaims dead tuples aggressively on high-churn `hosts`, `processes`, `components`, and `otel_service_metrics` tables |
| `autovacuum_analyze_scale_factor` | `0.02` | Keeps query planner statistics fresh during continuous 5-minute agent heartbeat cycles |
| `max_connections` | `200` *(with PgBouncer `default_pool_size = 40`)* | Caps backend memory overhead while multiplexing thousands of concurrent agent & UI connections |
