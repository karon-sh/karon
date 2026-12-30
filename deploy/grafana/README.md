# Karon Grafana Dashboard

Drop-in Grafana 10/11 dashboard for `karon-server` Prometheus metrics (`GET /metrics`).

- **Grafana.com Dashboard ID:** `26317` ([https://grafana.com/grafana/dashboards/26317](https://grafana.com/grafana/dashboards/26317))
- **Dashboard file:** [karon-dashboard.json](./karon-dashboard.json)
- **Dashboard UID:** `karon-runtime-atlas`
- **Datasource input:** `${DS_PROMETHEUS}` (ready for Grafana.com ID import and local JSON upload)

## 1. Configure Prometheus Scrape

Add a scrape job pointing at your `karon-server` instance (`:8080` by default).

### Without authentication (local / private network)

```yaml
scrape_configs:
  - job_name: karon-server
    scrape_interval: 30s
    metrics_path: /metrics
    static_configs:
      - targets: ["karon-server:8080"]
```

### With `KARON_READ_API_KEY` Bearer token (recommended for production)

When `karon-server` is started with `--read-api-key` (or `KARON_READ_API_KEY`), `/metrics` accepts that Bearer token even when OIDC SSO and RBAC are enabled:

```yaml
scrape_configs:
  - job_name: karon-server
    scrape_interval: 30s
    scheme: https
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/secrets/karon_read_api_key
    static_configs:
      - targets: ["karon.internal.example.com:8443"]
```

Verify the endpoint directly with `curl`:

```bash
curl -fsS -H "Authorization: Bearer ${KARON_READ_API_KEY}" \
  http://localhost:8080/metrics | head -n 20
```

## 2. Import Into Grafana

### Option A: Import directly from Grafana.com (ID `26317`)

1. Open Grafana (`Dashboards -> New -> Import`).
2. Enter Dashboard ID **`26317`** (from [Grafana Labs](https://grafana.com/grafana/dashboards/26317-karon-production-runtime-sbom-cve-atlas/)) and click **Load**.
3. Select your Prometheus datasource when prompted for **Prometheus** (`${DS_PROMETHEUS}`).
4. Click **Import**.

### Option B: Upload local JSON (`deploy/grafana/karon-dashboard.json`)

1. Open Grafana (`Dashboards -> New -> Import`).
2. Click **Upload dashboard JSON file** and select `deploy/grafana/karon-dashboard.json`.
3. Select your Prometheus datasource when prompted for **Prometheus** (`${DS_PROMETHEUS}`).
4. Click **Import**.

### Provisioning via GitOps / ConfigMap

If you provision dashboards from disk instead of the Grafana UI, replace `${DS_PROMETHEUS}` with your provisioned Prometheus datasource UID (for example, `prometheus`):

```bash
sed 's/\${DS_PROMETHEUS}/prometheus/g' deploy/grafana/karon-dashboard.json \
  > /etc/grafana/provisioning/dashboards/karon-dashboard.json
```

## 3. Zero-Dependency Local Docker Compose Verification

Run `karon-server` (with `--seed-demo`), Prometheus, and Grafana together locally in under 30 seconds. Create a temporary directory with the following two files and run `docker compose up`:

### `prometheus.yml`

```yaml
global:
  scrape_interval: 15s

scrape_configs:
  - job_name: karon-server
    metrics_path: /metrics
    static_configs:
      - targets: ["karon-server:8080"]
```

### `compose.observability.yml`

```yaml
services:
  karon-server:
    image: ghcr.io/karon-sh/karon-server:latest
    command: ["--addr=:8080", "--db=/data/karon.db", "--seed-demo"]
    ports:
      - "8080:8080"
    volumes:
      - karon-demo-data:/data

  prometheus:
    image: prom/prometheus:v2.55.1
    ports:
      - "9090:9090"
    volumes:
      - ./prometheus.yml:/etc/prometheus/prometheus.yml:ro
    depends_on:
      - karon-server

  grafana:
    image: grafana/grafana:11.3.0
    ports:
      - "3000:3000"
    environment:
      GF_AUTH_ANONYMOUS_ENABLED: "true"
      GF_AUTH_ANONYMOUS_ORG_ROLE: "Admin"
    depends_on:
      - prometheus

volumes:
  karon-demo-data:
```

Launch the stack:

```bash
docker compose -f compose.observability.yml up
```

Then:
1. Open Grafana at `http://localhost:3000`.
2. Add a Prometheus datasource pointing to `http://prometheus:9090`.
3. Import dashboard ID `26317` (or upload `deploy/grafana/karon-dashboard.json`) and select that Prometheus datasource.

## 4. Exposed Karon Metrics Reference

Every panel in `karon-dashboard.json` queries verified metrics emitted by `GET /metrics` (`internal/server/handlers_inventory.go`):

| Metric | Type | Labels | Description |
| --- | --- | --- | --- |
| `karon_apps_total` | gauge | none | Total tracked applications in Karon inventory |
| `karon_hosts_total` | gauge | none | Total tracked hosts, VMs, containers, and mainframes |
| `karon_processes_total` | gauge | none | Total live runtime processes currently discovered |
| `karon_components_total` | gauge | none | Total SBOM components tracked across hosts |
| `karon_eol_processes_total` | gauge | none | Live processes running an end-of-life runtime version |
| `karon_eol_hosts_total` | gauge | none | Hosts running an end-of-life operating system |
| `karon_shadow_processes_total` | gauge | none | Unmapped or shadow IT processes detected |
| `karon_legacy_processes_total` | gauge | none | Processes with legacy deployment artifacts (>1 year old) |
| `karon_unique_cves_total` | gauge | none | Distinct CVEs currently affecting deployed components |
| `karon_kev_vulnerabilities_total` | gauge | none | Actively exploited CISA KEV vulnerabilities on deployed components |
| `karon_exploitable_cves_total` | gauge | none | High-likelihood exploitable CVEs (CISA KEV or EPSS >= 10%) |
| `karon_vulnerabilities_total` | gauge | `severity` (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) | Vulnerability instances grouped by severity |
| `karon_tls_certs_expiring_total` | gauge | none | Discovered TLS certificates expiring within 30 days |
| `karon_tls_certs_expired_total` | gauge | none | Discovered TLS certificates already expired |
| `karon_high_risk_licenses_total` | gauge | none | Deployed SBOM components with high-risk copyleft or source-available licenses |
| `karon_posture_findings_total` | gauge | none | Live runtime hardening and misconfiguration findings |
| `karon_active_vex_total` | gauge | none | Active non-expired OpenVEX vulnerability triage statements |
| `karon_org_hygiene_score` | gauge | none | Organization-wide runtime hygiene score (0-100) |
| `karon_policy_violations_total` | gauge | none | Active runtime governance policy violations |
| `karon_attack_paths_total` | gauge | none | Live blast-radius attack paths to Tier-1 services or datastores |
| `karon_agents_online_total` | gauge | none | Connected healthy Karon agents seen within 10 minutes |
| `karon_agents_stale_total` | gauge | none | Stale or offline Karon agents needing attention |
| `karon_agents_mtls_expiring_total` | gauge | none | Agents with mTLS client certs expiring within 30 days or expired |
| `karon_agents_version_drift_total` | gauge | none | Connected agents running a different version than `karon-server` |
| `karon_snapshots_ingested_total` | counter | none | Total agent snapshots ingested since server start |
