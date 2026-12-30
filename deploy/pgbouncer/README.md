# PgBouncer 10,000-Host PostgreSQL 16 HA Configuration for Karon

This bundle provides a production-ready **PgBouncer** configuration (`pgbouncer.ini`) tuned for high-availability, multi-replica `karon-server` deployments managing **10,000+ hosts and 250,000+ live SBOM components** on PostgreSQL 16.

## 1. Why Transaction Pooling Works Safely with Karon

- **PostgreSQL 16 Row-Level Security (RLS):** Every Karon PostgreSQL read and write executes inside a transaction that calls `SELECT set_config('app.current_tenant', $1, true)` (equivalent to `SET LOCAL app.current_tenant`). Because the setting is strictly transaction-local (`is_local = true`), it resets automatically on `COMMIT` or `ROLLBACK`, making `pool_mode = transaction` completely safe for multi-tenant RLS isolation with zero session bleed.
- **Prepared Statement Compatibility (`pgx/v5`):** Karon uses `github.com/jackc/pgx/v5/stdlib` and prepares batch statements inside transactions (`tx.PrepareContext`) when refreshing materialized rollups and ingesting OpenTelemetry metrics.
  - **PgBouncer 1.21+ (Recommended):** `pgbouncer.ini` sets `max_prepared_statements = 200`, enabling native protocol-level prepared statement multiplexing in `pool_mode = transaction`.
  - **PgBouncer < 1.21 (Fallback):** Append `&default_query_exec_mode=simple_protocol` to the Karon PostgreSQL DSN so `pgx` avoids server-side named prepared statements.
- **HA Advisory Locks Note:** `karon-server` uses session-level PostgreSQL advisory locks (`pg_try_advisory_lock`) to coordinate singleton scheduled tasks (periodic CVE sync, pruning, OTLP export, DX/ServiceNow sync) across replicas. For strict multi-replica singleton locking, either run scheduled sync on a designated worker replica connected to the `karon_session` alias (`pool_mode = session`), or point the primary pool to PostgreSQL directly for background sync jobs while routing all high-concurrency HTTP/ingest traffic through `karon` (`pool_mode = transaction`).

---

## 2. Connecting `karon-server` to PgBouncer (`:6432`)

Point `--db` (or `KARON_DB`) at PgBouncer port `6432` while keeping materialized rollups enabled (`KARON_ENABLE_MATERIALIZED_ROLLUPS=true`, enabled by default in Karon v2.2.0+):

```bash
export KARON_DB="postgres://karon:${KARON_DB_PASSWORD}@pgbouncer.internal:6432/karon?sslmode=require"
export KARON_ENABLE_MATERIALIZED_ROLLUPS="true"
export KARON_ENABLE_POSTGRES_RLS="true"   # Optional: enforce PostgreSQL 16 RLS tenant policies
export KARON_OTEL_METRICS_TTL="1h"        # Optional: staleness TTL for OTel traffic correlation

karon-server \
  --addr=":8080" \
  --db="${KARON_DB}" \
  --enable-materialized-rollups=true \
  --enable-postgres-rls=true
```

> **Tip (`pgx` fallback for PgBouncer < 1.21):**
> ```bash
> export KARON_DB="postgres://karon:${KARON_DB_PASSWORD}@pgbouncer.internal:6432/karon?sslmode=require&default_query_exec_mode=simple_protocol"
> ```

### Generating `/etc/pgbouncer/userlist.txt` (SCRAM-SHA-256)

Never store plaintext passwords in `userlist.txt`. Export the `SCRAM-SHA-256` verifier directly from PostgreSQL 16:

```sql
SELECT '"' || rolname || '" "' || rolpassword || '"'
FROM pg_authid
WHERE rolname IN ('karon', 'pgbouncer_admin', 'pgbouncer_stats');
```

Store the output in `/etc/pgbouncer/userlist.txt` with mode `0600` owned by the `pgbouncer` service user, and mount TLS certificates matching `client_tls_*` and `server_tls_ca_file` in `pgbouncer.ini`.

---

## 3. Recommended PostgreSQL 16 Tuning (10,000-Host / 250k-Component Estate)

Target sizing for a dedicated PostgreSQL 16 primary node (e.g., **8–16 vCPU, 32 GiB RAM, NVMe/gp3 SSD** behind PgBouncer):

```ini
# postgresql.conf — Karon 10,000-Host Production Profile (32 GiB RAM host)
max_connections = 150                     # Bounded by PgBouncer (max_db_connections = 100 + admin headroom)
shared_buffers = 8GB                      # ~25% of system RAM
effective_cache_size = 24GB               # ~75% of system RAM (planner cost hint)
work_mem = 32MB                           # Fast in-memory sorts/hash joins during rollup refreshes
maintenance_work_mem = 1GB                # Fast index builds and VACUUM passes

# Storage & Checkpoints (NVMe / Cloud SSD)
random_page_cost = 1.1
effective_io_concurrency = 200
wal_compression = zstd
checkpoint_completion_target = 0.9
max_wal_size = 4GB

# Aggressive Autovacuum for High-Churn Snapshot, Component & Rollup Tables
autovacuum = on
autovacuum_max_workers = 4
autovacuum_naptime = 15s
autovacuum_vacuum_scale_factor = 0.02     # Vacuum after 2% dead tuples (prevents bloat on components/processes)
autovacuum_analyze_scale_factor = 0.01    # Keep planner stats fresh for tenant_id + purl indexes
autovacuum_vacuum_cost_limit = 1000
```

For the highest-churn tables (`components`, `processes`, `snapshots`, `otel_service_metrics`), you can tighten per-table autovacuum thresholds even further:

```sql
ALTER TABLE components SET (autovacuum_vacuum_scale_factor = 0.01, autovacuum_analyze_scale_factor = 0.005);
ALTER TABLE otel_service_metrics SET (autovacuum_vacuum_scale_factor = 0.01, autovacuum_vacuum_threshold = 50);
```

---

## 4. Verifying 10,000-Host Latency Budgets with `make bench-scale`

Karon ships a 10,000-host / 250,000-component scale verification test (`TestEnterpriseScale10kHostsLatencyBudget`, enforcing strict **p99 < 150ms** across `GetOverview`, `ListApps`, and `GetServiceTopology`) and a rollup benchmark (`BenchmarkEnterprise10kHostsRollups`).

### Local in-memory SQLite validation
```bash
make bench-scale
```

### Live PostgreSQL 16 + PgBouncer validation
Set `KARON_TEST_POSTGRES_DSN` to your staging PostgreSQL 16 or PgBouncer (`:6432`) endpoint. Each run uses an isolated `scale10k_<timestamp>` / `bench10k_<timestamp>` tenant slug:

```bash
KARON_TEST_POSTGRES_DSN="postgres://karon:${KARON_DB_PASSWORD}@pgbouncer.internal:6432/karon?sslmode=require" \
  make bench-scale
```

### Monitoring Pool Saturation
Connect to PgBouncer's admin console (`psql -p 6432 -U pgbouncer_admin pgbouncer`) and inspect:
- `SHOW POOLS;` — verify `cl_waiting` stays `0` and `maxwait` stays `< 1s` during fleet ingest spikes.
- `SHOW STATS;` — verify `avg_wait_time` and `avg_query_time` align with Karon's sub-150ms p99 SLA.
- `GET /api/v1/admin/rollups/status` — confirm `enabled: true`, `overview_cached: true`, and `topology_cached: true` on each `karon-server` replica.
