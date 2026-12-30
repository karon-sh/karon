# Karon Third-Party Integrations & Automation Cookbook

Karon is designed to sit cleanly inside your existing engineering, security, ITSM, and observability stack with **zero vendor lock-in** and **standard open formats** (CycloneDX 1.5, OpenVEX v0.2.0, Prometheus/OpenMetrics, MCP JSON-RPC 2.0, JSONL SIEM, and Backstage YAML).

> Prefer an interactive searchable version? Open the live [Engineering Docs & Integration Guides](https://karon.sh/?docs=integrations-renovate-ai-mcp) on GitHub Pages.

---

## Quick Integration Matrix

| Platform | Integration Method | Auth / Env Vars | Read / Write |
|---|---|---|---|
| **Mend Renovate** | Org preset `GET /api/v1/renovate-preset.json` or per-app `GET /api/v1/apps/{id}/renovate` | Optional `KARON_READ_API_KEY` | Read-only JSON |
| **Claude Code & GitHub Copilot** | Built-in MCP Server (`POST /api/v1/mcp` or `karon-server --mcp-stdio`, **14 read-only tools**) + `GET /api/v1/apps/{id}/ai-prompts` | `KARON_READ_API_KEY` / OIDC SSO RBAC | Strictly Read-Only |
| **Slack & Microsoft Teams (Two-Way SOC & Fix Bot + Alerts)** | Real-time KEV/Shadow/TLS/mTLS alerts, weekly digests (`--digest-interval=168h`), and **two-way Interactive Zero-Day SOC & Fix Bot** (`/api/v1/bots/slack/*`, `/api/v1/bots/teams/events`) with `/karon` triage, 1-click Fix PR / Draft OpenVEX / Draft Incident buttons & Adaptive Cards 1.4 | `KARON_SLACK_SIGNING_SECRET`, `KARON_SLACK_BOT_TOKEN`, `KARON_SLACK_WEBHOOK_URL`, `KARON_SOC_BOT_CHANNEL_SCOPES`, `KARON_TEAMS_HMAC_SECRET`, `KARON_TEAMS_WEBHOOK_URL` | Signed Two-Way Bot & Outbound Webhook |
| **GitHub / GitLab Remediation PR Bot** | Deterministic 1-click & opt-in event-triggered Fix PRs (`POST /api/v1/remediation/pr`) from Top-3 Fixes & Slack buttons (human merge required, optional BYO-LLM / Ollama) | `KARON_PR_BOT_ALLOWED_REPOS`, `KARON_GITHUB_TOKEN`, `KARON_GITLAB_TOKEN`, optional `KARON_LLM_*` | Scoped Branch & PR Only |
| **ServiceNow (Bidirectional CMDB & ITSM)** | Pulls authoritative CMDB metadata (`team`/`owner`/`business_unit`/`criticality`), idempotent `cmdb_ci_appl` + `incident` upsert, and auto-resolves cleared CVEs (`--servicenow-sync-interval`) | `KARON_SERVICENOW_INSTANCE`, `_USER`, `_PASSWORD` | Bidirectional Table API |
| **Jira Remediation Epics** | Idempotent Jira epics/tasks (`POST /api/v1/integrations/jira/sync`) via `/rest/api/3/search/jql` with team-managed `"Task"` fallback, embedding live Renovate + Claude Code + Copilot fix prompts | `KARON_JIRA_URL`, `_EMAIL`, `_TOKEN`, `_PROJECT`, optional `KARON_JIRA_ISSUE_TYPE` | Jira REST API |
| **Linear Remediation Issues** | Idempotent GraphQL issue sync (`POST /api/v1/integrations/linear/sync`) deduplicated via `karon-dedup` markers, embedding Renovate + secret-free Claude Code & Copilot fix prompts | `KARON_LINEAR_API_KEY`, optional `KARON_LINEAR_TEAM_KEY`, `KARON_LINEAR_TEAM_ID`, `KARON_LINEAR_ENDPOINT` | Dry-Run Preview & Linear GraphQL API |
| **PagerDuty (Events API v2)** | Deterministic `karon-kev::<app>::<cve>` P1 KEV escalations with per-team routing (`POST /api/v1/integrations/pagerduty/trigger`) | `KARON_PAGERDUTY_ROUTING_KEY`, optional `KARON_PAGERDUTY_EVENTS_URL` (EU: `https://events.eu.pagerduty.com/v2/enqueue`) | Events API v2 |
| **SCIM 2.0 (Entra / Okta / Google)** | Dynamic group-to-RBAC sync (`karon-admin`, `karon-team-<slug>`) & instant `active=false` deprovisioning (`/scim/v2/Users`, `/Groups`) | `KARON_SCIM_TOKEN` | RFC 7643/7644 SCIM 2.0 |
| **Multi-Enclave Federation & 1-Click mTLS** | Signed gzipped spoke-to-hub rollups (`POST /api/v1/federation/rollup`) & bootstrap mTLS enrollment + zero-restart rotation (`POST /api/v1/enrollment/*`) | `KARON_HUB_URL`, `KARON_HUB_SIGNING_SECRET`, `KARON_ENROLL_CA_CERT` | HMAC-SHA256 / PKI mTLS |
| **DX (`getdx.com`)** | `GET /api/v1/scorecards` (`dx_catalog_preview`) + scheduled HA-locked `POST /api/v1/integrations/dx/sync` (`--dx-sync-interval`) | `KARON_READ_API_KEY`, `KARON_DX_API_TOKEN` | Catalog & Scorecards Sync |
| **Spotify Backstage** | `GET /api/v1/apps/{id}/backstage` (`catalog-info.yaml`) | Optional `KARON_READ_API_KEY` | Standard YAML Entity |
| **GitHub Code Scanning (SARIF 2.1.0)** | `GET /api/v1/sarif` (fleet) & `GET /api/v1/apps/{id}/sarif` (per-app) + [`deploy/github-actions/karon-sarif-upload.yml`](../deploy/github-actions/karon-sarif-upload.yml) | Optional `KARON_READ_API_KEY` or OIDC RBAC | Read-Only SARIF 2.1.0 |
| **OWASP Dependency-Track** | `POST /api/v1/integrations/dependency-track/sync` pushing CycloneDX 1.5/1.6 BOMs (`karon:loaded_in_memory`, `karon:serving_now`) to `PUT /api/v1/bom` | `KARON_DTRACK_URL`, `KARON_DTRACK_API_KEY`, optional `KARON_DTRACK_AUTO_CREATE`, `KARON_DTRACK_ALLOW_PRIVATE_NET` | Dry-Run Preview & BOM Push |
| **OWASP DefectDojo** | `POST /api/v1/integrations/defectdojo/sync` uploading sanitized SARIF 2.1.0 scans to `POST /api/v2/import-scan/` (`scan_type=SARIF`) | `KARON_DEFECTDOJO_URL`, `KARON_DEFECTDOJO_API_KEY`, `KARON_DEFECTDOJO_ENGAGEMENT_ID`, optional `KARON_DEFECTDOJO_ALLOW_PRIVATE_NET` | Dry-Run Preview & SARIF Import |
| **Prometheus `/metrics`** | `GET /metrics` (25 runtime, EOL, KEV, attack-path, license, TLS & agent gauges/counters) | Optional `KARON_READ_API_KEY` | Pull Scrape |
| **Grafana Dashboard (`26317` / `deploy/grafana/karon-dashboard.json`)** | Official Grafana Labs Dashboard ID **`26317`** ([`grafana.com/grafana/dashboards/26317`](https://grafana.com/grafana/dashboards/26317), `Dashboards -> New -> Import -> 26317`) or local JSON (`UID: karon-runtime-atlas`, `${DS_PROMETHEUS}`) + [`deploy/grafana/README.md`](../deploy/grafana/README.md) | Uses Prometheus scrape of `GET /metrics` | Dashboard ID `26317` & GitOps |
| **OpenTelemetry Traffic Correlation (`v2.2.0`)** | Inbound OTLP/HTTP JSON (`resourceMetrics`) or Karon JSON batch (`POST /api/v1/otel/metrics`) + RBAC-scoped `GET /api/v1/otel/services` enriching Attack Path ranking & Topology traffic badges | `KARON_API_KEY` (ingest) / `KARON_READ_API_KEY` or OIDC RBAC (read) | Inbound Metrics & Read API |
| **Splunk / Datadog / Elastic / Sentinel** | `--audit-log=/var/log/karon/audit.jsonl` OR `GET /api/v1/audit?format=jsonl` | `admin` / `security_auditor` RBAC or `KARON_READ_API_KEY` | SHA-256 Hash-Chained JSONL |
| **GitHub Actions / GitLab CI** | `karon-agent --scan-image=<ref> --policy-fail-on=high` | `KARON_API_KEY` or mTLS client cert | Exit Code `0` / `2` |

---

## 1. Mend Renovate (Org-Wide Preset & Per-App Config)

Static Renovate configs don't know which vulnerabilities are actually deployed in production, which CVEs have OpenVEX waivers, or which dependencies carry unapproved `AGPL` / `BSL` / `SSPL` licenses.

### Option A — Org-Wide Shared Preset (Recommended)
Add one line to `renovate.json` in every service repository:

```json
{
  "$schema": "https://docs.renovatebot.com/renovate-schema.json",
  "extends": [
    "https://karon.internal:8080/api/v1/renovate-preset.json"
  ]
}
```

What Karon automatically maintains in `/api/v1/renovate-preset.json`:
- **P0 CISA KEV & Critical CVEs (`prPriority: 100`, `schedule: ["at any time"]`)** with `allowedVersions: ">=<fixed>"` and live production affected-service notes.
- **Legal Guardrails (`enabled: false`)** blocking silent auto-bumps on high-risk copyleft/source-available libraries (e.g., `com.itextpdf:itextpdf`) with permissive replacement notes (`org.apache.pdfbox:pdfbox`).
- **EOL Runtime Modernization (`prPriority: 80`)** prioritizing Dockerfiles and toolchain upgrades.
- **OpenVEX suppression**: CVEs marked `not_affected` or `risk_accepted` are excluded so teams never receive duplicate PR noise.
- **Weekly routine batching (`prPriority: 10`)** for non-security updates.

### Option B — Per-Team or Per-App Export
```bash
# Team-scoped preset:
curl -fsS -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8080/api/v1/renovate-preset.json?team=supply-chain" -o renovate.json

# App-specific renovate.json:
curl -fsS -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8080/api/v1/apps/warehouse-erp-legacy::prod/renovate?download=1" -o renovate.json
```

---

## 2. Claude Code & GitHub Copilot (Built-In Read-Only MCP Server)

Karon embeds a **zero-dependency, strictly read-only Model Context Protocol (MCP) JSON-RPC 2.0 server** exposing **14 production-grounded read-only tools**:
- **Core Fleet & Topology (7)**: `karon_overview`, `karon_search_blast_radius`, `karon_get_app_context`, `karon_get_fix_kit`, `karon_get_attack_paths`, `karon_list_policy_violations`, `karon_get_team_scorecards`
- **Crypto, AI Radar & Campaigns (3)**: `karon_get_cbom_summary`, `karon_get_ai_radar`, `karon_list_campaigns`
- **`v2.1.0` Runtime-Truth Expansion (4)**: `karon_get_top_fixes`, `karon_get_loaded_cves`, `karon_get_sbom_diff`, `karon_get_ai_mlbom`

Plus **3 JSON resources** (`karon://overview`, `karon://renovate-preset.json`, `karon://scorecards`).

> **Security Guarantee**: MCP responses strip host IPs, raw process command lines, and credentials, enforce caller RBAC team scopes, and record every tool invocation to Karon's SHA-256 SIEM audit stream.

### Claude Code (HTTP Transport)
```bash
claude mcp add --transport http karon https://karon.internal:8080/api/v1/mcp \
  --header "Authorization: Bearer ${KARON_READ_API_KEY}"
```

### GitHub Copilot / VS Code (`.vscode/mcp.json`)
```json
{
  "inputs": [
    {
      "id": "karon_read_token",
      "type": "promptString",
      "description": "Karon Read API Bearer Token",
      "password": true
    }
  ],
  "servers": {
    "karon-runtime-atlas": {
      "type": "http",
      "url": "https://karon.internal:8080/api/v1/mcp",
      "headers": {
        "Authorization": "Bearer ${input:karon_read_token}"
      }
    }
  }
}
```

### Air-Gapped / Local Stdio Transport (`karon-server --mcp-stdio`)
```json
{
  "mcpServers": {
    "karon": {
      "command": "/usr/local/bin/karon-server",
      "args": ["--mcp-stdio", "--db=/var/lib/karon/karon.db"]
    }
  }
}
```

### Copy-Ready Prompts (No MCP Required)
Every application in `/app` → **Renovate & AI Fix Kit** also provides 1-click sanitized prompts via `GET /api/v1/apps/{id}/ai-prompts` (`claude_code_prompt` and `copilot_prompt`).

---

## 3. Slack & Microsoft Teams

### 3A. Two-Way Interactive Zero-Day SOC & Remediation Fix Bot (`v2.1.0`)

Turn Slack or Microsoft Teams into a **runtime-grounded SOC war room** backed directly by Karon's in-memory reachability (`CONFIRMED LOADED`), live Attack Paths, and Top-3 Fixes Blast-Radius Simulator.

> **3-Minute Live Setup Guide:** Follow [`docs/SLACK_SETUP.md`](./SLACK_SETUP.md) to create a workspace, install the 1-click Slack App Manifest ([`deploy/slack/karon-slack-app-manifest.yaml`](../deploy/slack/karon-slack-app-manifest.yaml)), verify locally with `./scripts/test-slack-integration.sh`, and test live alerts & Fix PR buttons.

**Endpoints:**
- `POST /api/v1/bots/slack/events` — Slack Events API (`url_verification` + `@karon` `app_mention`)
- `POST /api/v1/bots/slack/commands` — `/karon` slash commands
- `POST /api/v1/bots/slack/interactions` — Block Kit action buttons (`Preview Fix PR`, `Open Fix PR`, `Draft OpenVEX`, `Draft Incident`)
- `POST /api/v1/bots/slack/test-alert` — Admin endpoint to preview or deliver a live proactive `CONFIRMED LOADED` CISA KEV alert (`{"send": true}`)
- `POST /api/v1/bots/teams/events` — Microsoft Teams Outgoing Webhook returning Adaptive Cards 1.4
- `GET /api/v1/bots/status` — Bot readiness & guardrail configuration status

**Supported Slash Commands & `@karon` Mentions (100% Deterministic Offline-First; Optional BYO-LLM / Ollama via `KARON_LLM_*`):**
- `/karon cve CVE-2021-44228` or `/karon blast log4j` — Stratifies affected workloads into **Tier-1 Urgent (`CONFIRMED LOADED` + Attack Path)**, **Active In-Memory (Internal)**, and **On-Disk Only (Unloaded Noise)**.
- `/karon top-fixes [team]` — Runs the RBAC-scoped Top-3 Fixes Blast-Radius Simulator with per-fix **Preview Fix PR** / **Open Fix PR** buttons.
- `/karon attack-paths [app]` — Lists active internet-exposed / KEV-to-Tier-1 service topology paths.
- `/karon fix <app> <pkg> [ver] [--live]` — Generates a deterministic manifest diff preview (or opens an idempotent `karon/fix-*` GitHub/GitLab PR when `--live` is passed on an allowlisted repo).
- `/karon draft-vex <app> <cve>` — Creates a fail-closed OpenVEX draft pending human AppSec sign-off in Karon Console (rejects `CONFIRMED LOADED` CVEs).
- `/karon draft-incident <CVE>` — Generates a deduplicated (`karon-cve-*` / `karon-app-*`) Jira & ServiceNow incident preview.

**Security Guardrails:**
- Cryptographic **HMAC-SHA256** verification (`X-Slack-Signature` + 5-minute replay window; `Authorization: HMAC` for MS Teams).
- **Fail-closed channel-to-team RBAC** via `KARON_SOC_BOT_CHANNEL_SCOPES` (e.g. `C01SECOPS01=admin:*,C02CHECKOUT=team_member:checkout`); unmapped channels receive `403 Forbidden`.
- **Human-merge-only PRs** (`KARON_PR_BOT_ALLOWED_REPOS`, `KARON_PR_BOT_MAX_OPEN_PRS=3`, `KARON_PR_BOT_COOLDOWN=24h`), **fail-closed VEX drafts**, **zero host mutation**, **zero raw IPs/secrets**, and full SHA-256 SIEM audit logging.

### 3B. Real-Time CRITICAL / CISA KEV Alerts + Weekly Executive Digests
1. Create an **Incoming Webhook** in Slack (e.g. `#security-alerts` or `#platform-hygiene`) or Microsoft Teams.
2. Configure `karon-server`:

```bash
export KARON_WEBHOOK_URL="https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXX"
export KARON_DIGEST_INTERVAL="168h"   # Optional automated weekly Monday Block Kit digest
./bin/karon-server --addr=:8080 --db="$KARON_DB" --web-dir=web/dist
```

3. Preview or trigger a digest on demand:
```bash
curl -fsS -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8080/api/v1/integrations/slack/digest" | jq '.summary_text'

curl -fsS -X POST -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8080/api/v1/integrations/slack/digest" | jq '{sent, delivery_note}'
```

---

## 4. ServiceNow (CMDB `cmdb_ci_appl` & P0 Security Incidents)

Karon models live application CIs (including exact runtime version, EOL status, and Git provenance) and P0 Security Incidents (actively exploited CISA KEVs, expired TLS certs, and critical posture findings).

### Step 1 — Preview Without Credentials (CAB / ITSM Review)
```bash
curl -fsS -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8080/api/v1/integrations/servicenow/preview" | \
  jq '{live_connected, cmdb_count: (.cmdb_records|length), incident_count: (.incidents|length)}'
```

### Step 2 — Least-Privilege ServiceNow Account & Live Sync
1. Create a ServiceNow user (e.g., `svc_karon_sync`) with **Web service access only** enabled.
2. Grant Table API write ACLs strictly to:
   - `/api/now/table/cmdb_ci_appl`
   - `/api/now/table/incident`
3. Set environment variables on `karon-server`:
```bash
export KARON_SERVICENOW_INSTANCE="https://your-org.service-now.com"
export KARON_SERVICENOW_USER="svc_karon_sync"
export KARON_SERVICENOW_PASSWORD="${SNOW_SERVICE_PASSWORD}"
```
4. Trigger **idempotent** live sync (looks up existing `correlation_id` via `GET` and `PATCH`es in place so repeated runs create zero duplicate CIs or incidents):
```bash
curl -fsS -X POST -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8080/api/v1/integrations/servicenow/sync" | jq '{created_count, updated_count, sync_note}'
```

---

## 5. DX (`getdx.com`) Engineering Intelligence & Scorecards

DX combines developer experience telemetry with software catalog properties and engineering scorecards. Karon exposes live, production-grounded entities (`identifier`, `name`, `owner_team`, `domain`, `properties.hygiene_score`, `eol_count`, `kev_count`, `provenance_coverage_pct`) in `GET /api/v1/scorecards` AND ships a native server-side push endpoint (`POST /api/v1/integrations/dx/sync`).

### Native Server-Side Push into DX Entities API
```bash
export KARON_DX_API_TOKEN="${DX_WEB_API_TOKEN}"
export KARON_DX_API_URL="https://api.getdx.com"   # optional default

# Trigger from UI (Integrations -> Sync Catalog to DX) or nightly cron:
curl -fsS -X POST -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8080/api/v1/integrations/dx/sync" | jq '{synced_count, total_entities, sync_note}'
```

### Alternative Pull Script (Offline / Air-Gapped Staging)
```bash
curl -fsS -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8080/api/v1/scorecards" | \
jq -c '.dx_catalog_preview[]' | while read -r entity; do
  curl -fsS -X POST "https://api.getdx.com/entities.upsert" \
    -H "Authorization: Bearer ${DX_WEB_API_TOKEN}" \
    -H "Content-Type: application/json" \
    -d "$entity"
done
```

> You can also pull the complete executive inventory CSV (`GET /api/v1/export/inventory.csv`) or 30-day team burn-down array (`.trends` in `/api/v1/scorecards`) into DX Data Cloud / BigQuery / Snowflake.

---

## 6. Spotify Backstage Software Catalog

Export a valid `backstage.io/v1alpha1` `Component` manifest for any live application (including legacy VMs and mainframes that lack a `catalog-info.yaml` in Git):

```bash
curl -fsS -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8080/api/v1/apps/order-fulfilment-api::prod/backstage" -o catalog-info.yaml
```

---

## 7. Prometheus & Grafana

Scrape `GET /metrics` with your `KARON_READ_API_KEY` Bearer token:

```yaml
scrape_configs:
  - job_name: karon
    scrape_interval: 60s
    metrics_path: /metrics
    authorization:
      credentials_file: /etc/prometheus/secrets/karon_read_api_key
    static_configs:
      - targets: ['karon-server.karon-system.svc:8080']
```

Key exported gauges:
- `karon_org_hygiene_score` (0–100)
- `karon_kev_vulnerabilities_total` & `karon_exploitable_cves_total`
- `karon_attack_paths_total`
- `karon_eol_processes_total` & `karon_eol_hosts_total`
- `karon_tls_certs_expired_total` & `karon_tls_certs_expiring_total`
- `karon_high_risk_licenses_total`, `karon_posture_findings_total`, `karon_policy_violations_total`
- `karon_agents_online_total`, `karon_agents_stale_total`, `karon_agents_mtls_expiring_total`, `karon_agents_version_drift_total`

> **Ready-to-import Grafana 10/11 Dashboard (Official Grafana Labs ID `26317`)**: Import directly from Grafana Labs at [`https://grafana.com/grafana/dashboards/26317`](https://grafana.com/grafana/dashboards/26317) via **`Dashboards -> New -> Import -> 26317`**, or import [`deploy/grafana/karon-dashboard.json`](../deploy/grafana/karon-dashboard.json) (`UID: karon-runtime-atlas`, datasource `${DS_PROMETHEUS}`) for air-gapped environments to get instant executive, security, and agent-health panels. See [`deploy/grafana/README.md`](../deploy/grafana/README.md) for GitOps provisioning (`sed` datasource substitution), a zero-dependency local Docker Compose stack (`karon-server` + Prometheus + Grafana), and the full 25-metric reference table:
>
> ```bash
> # Provision via GitOps / ConfigMap (replace ${DS_PROMETHEUS} with your datasource UID):
> sed 's/\${DS_PROMETHEUS}/prometheus/g' deploy/grafana/karon-dashboard.json \
>   > /etc/grafana/provisioning/dashboards/karon-dashboard.json
> ```

---

## 8. SIEM Audit Stream (Splunk, Datadog, Microsoft Sentinel, Elastic)

Every security-relevant event (`snapshot.ingested` with verified `mTLS CN`, `vex.upserted`, `vex.deleted`, `mcp.tool_called`, `policy.ci_gate_evaluated`, `slack.digest_sent`, `servicenow.synced`, `auth.denied`) is written to an append-only **SHA-256 hash-chained JSONL** audit log (`prev_hash` → `entry_hash`).

### Option A — Local File Sink (Fluent Bit / Splunk Universal Forwarder / Datadog Agent)
```bash
./bin/karon-server --addr=:8443 --db="$KARON_DB" \
  --audit-log=/var/log/karon/audit.jsonl \
  --tls-cert=/etc/karon/tls/server.crt --tls-key=/etc/karon/tls/server.key \
  --tls-client-ca=/etc/karon/tls/agent-ca.pem --mtls-require-agent
```

### Option B — Authenticated NDJSON Pull API
```bash
curl -fsS -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8443/api/v1/audit?format=jsonl&limit=500"
```

---

## 9. GitHub Actions / GitLab CI Pre-Deploy Image Gate

Block merges or deployments introducing CISA KEVs, high-risk copyleft licenses (`AGPL`/`BSL`), EOL runtimes, or critical hardening violations **without mutating live production inventory**:

```yaml
- name: Karon Pre-Deploy Policy Gate
  env:
    KARON_API_KEY: ${{ secrets.KARON_API_KEY }}
  run: |
    karon-agent --scan-image="ghcr.io/your-org/order-api:${GITHUB_SHA}" \
      --server="${{ vars.KARON_SERVER_URL }}" \
      --app="order-api" --env="prod" --policy-fail-on=high
```
Exits `0` on `PASS` and `2` on `FAIL` with a JSON violation report to stdout.

---

## 10. OpenTelemetry (OTLP/HTTP Metrics Export — Datadog, Dynatrace, New Relic, Grafana Cloud)

Stream live Karon KPIs (`karon.apps.total`, `karon.vulnerabilities.critical`, `karon.vulnerabilities.kev`, `karon.eol.processes`, `karon.attack_paths.total`, `karon.agents.online`, `karon.agents.mtls_expiring`) directly to any OTLP/HTTP Collector without installing extra SDKs:

```bash
./bin/karon-server --addr=:8443 --db="$KARON_DB" \
  --otlp-endpoint="https://otlp-gateway-prod-eu-west-0.grafana.net/otlp/v1/metrics" \
  --otlp-headers="Authorization=Basic ${GRAFANA_OTLP_TOKEN}" \
  --otlp-interval=60s
```

---

## 11. OpenTelemetry Service & Request-Rate Correlation (`v2.2.0`)

Pair Karon's passive TCP/conntrack service topology with live OpenTelemetry request-rate, error-rate, and latency signals so **internet-exposed, high-traffic workloads automatically rank ahead of idle endpoints** in Attack Paths and Topology views.

### Endpoints & Configuration

| Endpoint / Flag | Auth & Scope | Purpose |
| :--- | :--- | :--- |
| `POST /api/v1/otel/metrics` | `Authorization: Bearer ${KARON_API_KEY}` (plus mTLS if `--mtls-require-agent` is enabled) OR authenticated `admin` RBAC role | Ingests either standard **OTLP/HTTP JSON (`resourceMetrics`)** or a concise **Karon JSON batch (`services`)** (supports optional `Content-Encoding: gzip`, 4 MiB body cap, up to 2,000 services/batch; recorded to SIEM audit log as `otel.metrics_ingested`) |
| `GET /api/v1/otel/services` | `KARON_READ_API_KEY` or OIDC SSO session (strictly RBAC team-scoped) | Lists active OTel-correlated services, RPS, error rate, p95 latency, `traffic_tier`, and correlation counts within the staleness TTL |
| `--otel-metrics-ttl=1h` / `KARON_OTEL_METRICS_TTL` | Default `1h` | Staleness window after which unrefreshed OTel service telemetry ages out of `GET /api/v1/otel/services` and topology enrichment |

### Option A — OpenTelemetry Collector `otlphttp` Exporter (YAML)

Point your existing OpenTelemetry Collector (e.g. `spanmetrics` connector or HTTP/gRPC server metrics pipeline) directly at `POST /api/v1/otel/metrics` using JSON encoding:

```yaml
exporters:
  otlphttp/karon:
    metrics_endpoint: "https://karon.internal:8080/api/v1/otel/metrics"
    encoding: json
    compression: gzip
    headers:
      Authorization: "Bearer ${env:KARON_API_KEY}"

service:
  pipelines:
    metrics/karon:
      receivers: [otlp]
      processors: [batch]
      exporters: [otlphttp/karon]
```

Karon automatically correlates incoming `resourceMetrics` to live applications using standard OpenTelemetry resource attributes (`service.name`, `k8s.deployment.name`, `karon.app_id`, and `deployment.environment` / `deployment.environment.name`) and extracts RPS, error percentage, and p95 latency from standard gauge, counter/sum, and histogram metrics.

### Option B — Concise Karon JSON Batch (`curl`)

For lightweight scripts, Prometheus remote-push adapters, or air-gapped smoke tests, POST a concise JSON batch directly:

```bash
curl -fsS -X POST "https://karon.internal:8080/api/v1/otel/metrics" \
  -H "Authorization: Bearer ${KARON_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "services": [
      {
        "service_name": "checkout-gateway",
        "environment": "prod",
        "rps": 482.5,
        "error_rate_pct": 1.4,
        "p95_latency_ms": 64.2,
        "source": "otel-collector"
      },
      {
        "service_name": "legacy-reporting-portal",
        "environment": "prod",
        "rps": 0.0,
        "error_rate_pct": 0.0,
        "p95_latency_ms": 12.0,
        "source": "otel-collector"
      }
    ]
  }' | jq '{ingested, correlated}'

# Verify RBAC-scoped correlated services
curl -fsS -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  "https://karon.internal:8080/api/v1/otel/services" | jq '{total, correlated_count, high_traffic_count, ttl_seconds}'
```

### How OTel Telemetry Enriches Topology & Attack Paths

- **`TopologyNode` Enrichment**: Matched applications expose `otel_service_name`, `request_rate_rps`, `error_rate_pct`, `p95_latency_ms`, and `traffic_tier` (`high` when `>= 100 RPS`, `active` when `> 0 RPS`, `idle` when `== 0 RPS`), rendered as live traffic badges in the Topology UI.
- **Traffic-Aware `AttackPath` Ranking**: Every `AttackPath` includes `entry_rps`, `entry_error_rate_pct`, `entry_traffic_tier`, and `traffic_rank_score`. Within each severity tier (`CRITICAL` before `HIGH`), Karon ranks internet-exposed high-traffic workloads ahead of idle endpoints by combining exposure (`internet-exposed` / `network-exposed`), CISA KEV count, Critical CVE count, and logarithmic live traffic weight (`log10(1 + rps) * 25 + error_rate_pct * 2`) — and appends live RPS/error context to the Attack Path reason string.
- **Local Verification**: Run `./scripts/test-otel-correlation.sh` against a local `karon-server` instance to verify both OTLP/HTTP `resourceMetrics` and concise JSON batch ingestion, RBAC-scoped `GET /api/v1/otel/services`, and traffic-prioritized `AttackPath` ordering end-to-end.

---

## 12. Enterprise OIDC SSO (Google Workspace, Microsoft Entra ID, Okta, Keycloak)

Karon supports standard OpenID Connect Discovery (`/.well-known/openid-configuration`) for zero-friction corporate SSO:

```bash
# Microsoft Entra ID (Azure AD)
export KARON_OIDC_ISSUER="https://login.microsoftonline.com/<TENANT_ID>/v2.0"
export KARON_OIDC_CLIENT_ID="<APP_CLIENT_ID>"
export KARON_OIDC_CLIENT_SECRET="<APP_CLIENT_SECRET>"
export KARON_OIDC_ALLOWED_DOMAINS="your-org.com"
export KARON_SESSION_SECRET="$(openssl rand -hex 32)"

# Okta (same variables — just swap the issuer URL)
export KARON_OIDC_ISSUER="https://your-org.okta.com/oauth2/default"
```

Register callback URL `https://<your-karon-host>/auth/oidc/callback` (or `/auth/google/callback` for Google Workspace). Combine with `--rbac-file` for per-team RBAC isolation.

---

## 13. GitHub Code Scanning (SARIF 2.1.0)

Surface Karon's `CONFIRMED LOADED` CVEs, CISA KEVs, and passive runtime hardening findings directly inside GitHub's native **Security -> Code Scanning** tab (free on all public repositories).

### Endpoints

- `GET /api/v1/sarif` - Fleet-wide RBAC-scoped, secret-sanitized SARIF 2.1.0 log.
- `GET /api/v1/apps/{id}/sarif` - Per-application SARIF 2.1.0 log with deterministic `partialFingerprints`, `karon_loaded_in_memory`, `cisa_kev`, `epss_score`, and upgrade guidance.

### Option A: Fetch SARIF via `curl`

```bash
# Fleet-wide SARIF 2.1.0 export
curl -fsS -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  -H "Accept: application/sarif+json" \
  "https://karon.internal:8080/api/v1/sarif" -o karon-runtime.sarif

# Single application SARIF 2.1.0 export
curl -fsS -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  -H "Accept: application/sarif+json" \
  "https://karon.internal:8080/api/v1/apps/checkout-api::prod/sarif" -o karon-checkout.sarif
```

### Option B: Drop-In GitHub Actions Workflow

Copy [`deploy/github-actions/karon-sarif-upload.yml`](../deploy/github-actions/karon-sarif-upload.yml) into `.github/workflows/karon-sarif-upload.yml` in your repository and configure:
- Secret or Variable `KARON_SERVER_URL` (e.g., `https://karon.example.com`)
- Secret `KARON_READ_API_KEY` (optional Bearer token matching `karon-server --read-api-key`)
- Variable `KARON_APP_ID` (optional; when unset, fetches fleet-wide `/api/v1/sarif`)

The workflow validates `.version == "2.1.0"` and uploads `karon-runtime.sarif` via `github/codeql-action/upload-sarif@v3`.

---

## 14. OWASP Dependency-Track (CycloneDX 1.5/1.6 Runtime BOM Sync)

Push Karon's runtime-verified CycloneDX 1.6 (or 1.5) SBOMs, preserving `karon:loaded_in_memory` and `karon:serving_now` component properties, into self-hosted OWASP Dependency-Track (`PUT /api/v1/bom`).

### Configuration & Dry-Run / Live Sync

```bash
# Optional live credentials (omit to run a zero-credential dry-run preview)
export KARON_DTRACK_URL="https://dtrack.internal.example.com"
export KARON_DTRACK_API_KEY="${DTRACK_API_KEY}"
export KARON_DTRACK_AUTO_CREATE="true"        # default: true
export KARON_DTRACK_ALLOW_PRIVATE_NET="true"  # opt-in for RFC1918/loopback self-hosted instances

# Sync all RBAC-accessible apps (or scope to one app_id and spec_version "1.5" / "1.6")
curl -fsS -X POST "https://karon.internal:8080/api/v1/integrations/dependency-track/sync" \
  -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"app_id": "checkout-api::prod", "spec_version": "1.6"}' | \
  jq '{live_connected, bom_count, synced_count, sync_note}'
```

When `KARON_DTRACK_URL` and `KARON_DTRACK_API_KEY` are unset, the endpoint returns a full dry-run preview payload without making outbound requests. Private/loopback targets are blocked by Karon's SSRF guard unless `KARON_DTRACK_ALLOW_PRIVATE_NET=true` is explicitly enabled.

---

## 15. OWASP DefectDojo (SARIF 2.1.0 Import Sync)

Import Karon's RBAC-scoped, secret-sanitized SARIF 2.1.0 findings (runtime CVEs, CISA KEVs, and passive posture findings) directly into an OWASP DefectDojo engagement (`POST /api/v2/import-scan/` with `scan_type=SARIF`).

### Configuration & Dry-Run / Live Sync

```bash
# Optional live credentials (omit to run a zero-credential dry-run preview)
export KARON_DEFECTDOJO_URL="https://defectdojo.internal.example.com"
export KARON_DEFECTDOJO_API_KEY="${DEFECTDOJO_API_TOKEN}"
export KARON_DEFECTDOJO_ENGAGEMENT_ID="42"
export KARON_DEFECTDOJO_ALLOW_PRIVATE_NET="true"  # opt-in for RFC1918/loopback self-hosted instances

# Import fleet-wide or per-app SARIF into DefectDojo
curl -fsS -X POST "https://karon.internal:8080/api/v1/integrations/defectdojo/sync" \
  -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"app_id": "checkout-api::prod", "engagement_id": 42}' | \
  jq '{live_connected, scan_type, engagement_id, sarif_result_count, synced, test_id, sync_note}'
```

When `KARON_DEFECTDOJO_URL` and `KARON_DEFECTDOJO_API_KEY` are unset, Karon returns a dry-run count and preview metadata with zero outbound network calls. Outbound URLs enforce SSRF protection unless `KARON_DEFECTDOJO_ALLOW_PRIVATE_NET=true` is explicitly set.

---

## 16. Linear Remediation Issues (GraphQL Sync)

Push idempotent, production-grounded remediation issues into Linear directly via GraphQL (`POST /api/v1/integrations/linear/sync`, zero external Go dependencies). Each issue maps apps with Critical CVEs to Priority `1` (Urgent) and High CVEs or EOL runtimes to Priority `2` (High), embedding a drop-in Mend Renovate `renovate.json` config plus secret-free Claude Code and GitHub Copilot fix prompts.

### Configuration (`karon-server` Environment Variables)

- `KARON_LINEAR_API_KEY`: Linear Personal API Key (sent as raw `Authorization: <API_KEY>` without `Bearer`). When unset, the endpoint runs in offline dry-run preview mode with zero outbound requests.
- `KARON_LINEAR_TEAM_KEY`: Target Linear team key (e.g., `KAR`; defaults to `KAR`).
- `KARON_LINEAR_TEAM_ID`: Optional direct Linear team UUID override (if omitted, Karon resolves the team UUID via GraphQL `teams` query).
- `KARON_LINEAR_ENDPOINT`: Optional GraphQL endpoint override (defaults to `https://api.linear.app/graphql`; protected by Karon's SSRF guard against private/loopback targets).

### Idempotent Dedup, RBAC Scoping & Usage

- **Idempotency**: Every issue description starts with an HTML comment marker `<!-- karon-dedup: karon-app-<sanitized-id> -->`. Before creating issues, Karon queries open (non-completed, non-canceled) issues on the target team and updates existing matches in place via `issueUpdate` (0 duplicates across repeated runs).
- **RBAC & Audit**: Requires an authorized AppSec/admin/team sync role (`POST /api/v1/integrations/linear/sync`), scopes applications strictly to the caller's RBAC teams, sanitizes ticket content before export, and logs `integration.linear.sync` to the SHA-256 SIEM audit stream.
- **App Filtering**: Pass an optional `{"app_id": "<app-id>"}` JSON body (or `?app_id=<app-id>` query parameter) to scope sync to a single application.

```bash
export KARON_LINEAR_API_KEY="${LINEAR_PERSONAL_API_KEY}"
export KARON_LINEAR_TEAM_KEY="KAR"

# Sync all RBAC-accessible apps requiring Critical/High CVE or EOL remediation
curl -fsS -X POST "https://karon.internal:8080/api/v1/integrations/linear/sync" \
  -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{}' | jq '{live_connected, team_key, created_count, updated_count, sync_note}'

# Scope sync to a single application (or run without KARON_LINEAR_API_KEY for dry-run preview)
curl -fsS -X POST "https://karon.internal:8080/api/v1/integrations/linear/sync" \
  -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"app_id": "checkout-api::prod"}' | jq '{live_connected, issues: (.issues | map({app_id, identifier, priority, status}))}'
```

---

## 17. Jira Cloud / Data Center & PagerDuty (Events API v2)

### Jira Remediation Epics (`POST /api/v1/integrations/jira/sync`)

Configure `KARON_JIRA_URL`, `KARON_JIRA_EMAIL`, `KARON_JIRA_TOKEN`, `KARON_JIRA_PROJECT`, and optional `KARON_JIRA_ISSUE_TYPE` (default `"Epic"`).

- **Jira Cloud v3 JQL Compatibility**: Karon queries existing open issues using `/rest/api/3/search/jql` (falling back to `/rest/api/2/search` only on HTTP `404` for legacy Jira Data Center / Server) and updates matches in place via `PUT /rest/api/2/issue/{key}` using label `karon-app-<sanitized-id>`.
- **Team-Managed Board `"Task"` Fallback**: When `KARON_JIRA_ISSUE_TYPE` is not explicitly pinned and Jira Cloud rejects `"Epic"` with HTTP `400`, Karon automatically retries creation once with issue type `"Task"`.
- Preview without credentials via `GET /api/v1/integrations/jira/preview` or sync live via `POST /api/v1/integrations/jira/sync`.

### PagerDuty P1 CISA KEV Escalations (`POST /api/v1/integrations/pagerduty/trigger`)

Configure `KARON_PAGERDUTY_ROUTING_KEY` (supports per-team routing keys) and optional `KARON_PAGERDUTY_EVENTS_URL`:

- **US Region (default)**: `https://events.pagerduty.com/v2/enqueue`
- **EU Service Region**: Set `KARON_PAGERDUTY_EVENTS_URL="https://events.eu.pagerduty.com/v2/enqueue"` for PagerDuty EU accounts (e.g., `*.eu.pagerduty.com`).
- Events use deterministic `dedup_key` values (`karon-kev::<app>::<cve>`) so repeated triggers deduplicate cleanly inside PagerDuty without alert storms. Preview via `GET /api/v1/integrations/pagerduty/preview`.
