---
title: "How we took 10,000-host fleet queries from 70 ms to under 1 ms in Go and PostgreSQL 16 without Redis"
subtitle: "O(1) dirty-flag materialized rollups, transaction-local PostgreSQL 16 FORCE ROW LEVEL SECURITY behind PgBouncer, and the write-amplification trade-offs we accepted."
published: false
description: "How we cut 10,000-host, 250,000-SBOM fleet queries in Karon to 60.6 us (GetOverview), 0.93 ms (ListApps), and 0.74 ms (GetServiceTopology) using Go, PostgreSQL 16, and PgBouncer with zero Redis dependency."
tags: go, postgres, performance, architecture
canonical_url: https://karon.hashnode.dev/how-we-took-10000-host-fleet-queries-from-70-ms-to-under-1-ms-in-go-and-postgresql-16-without-redis
---

At 2,500 hosts and 25,000 SBOM components, Karon's `GetOverview` query ran in 70 ms (`ListApps` took 37 ms, `GlobalSearch` took 44 ms). Push those same live SQL joins to 10,000 hosts and 250,000 SBOM components across 200 applications, and a cold fleet aggregation takes 1.296 seconds before the browser paints a single chart.

The reflex answer is to put Redis in front of the API. For a self-hosted Go security server, Redis creates more operational weight than it removes. Every operator has to deploy, patch, back up, and configure TLS for a second stateful store. Every multi-tenant endpoint has to duplicate the tenant boundary that PostgreSQL 16 `FORCE ROW LEVEL SECURITY` already enforces inside the database. And every snapshot ingest or OpenVEX approval introduces drift between a Postgres commit and a Redis TTL.

We wanted zero new dependencies in `go.mod`, one architecture across single-node SQLite and HA PostgreSQL 16, and p99 latencies far below our 150 ms SLA at 10,000 hosts. Storing precomputed JSON rollups in three tenant-scoped Postgres tables with O(1) dirty-flag invalidation brought `GetOverview` to 60.6 us, `ListApps` to 0.93 ms, and `GetServiceTopology` to 0.74 ms on our 10,000-host scale suite.

## Why live joins fall over at 250,000 SBOM components

[Karon](https://github.com/karon-sh/karon) (`karon-server`) ships as one zero-CGO Go binary (`18M`) backed by pure-Go SQLite (`modernc.org/sqlite`) for single-node installs and PostgreSQL 16 (`github.com/jackc/pgx/v5/stdlib`) for multi-replica deployments.

One `GET /api/v1/overview` request touches almost every table in the store. It counts apps, hosts, processes, SBOM components, expiring TLS certificates, change events, high-risk licenses, and posture findings. It then joins `components` against `component_vulnerabilities`, filters out active `vex_statements`, overlays CISA KEV and EPSS scores, builds runtime/OS/platform/environment histograms, and ranks the top vulnerable applications. `GetServiceTopology` adds `service_edges` and OpenTelemetry request rates (`otel_service_metrics`) on top of that app list.

Even with composite tenant-scoped indexes (`idx_components_tenant_app_purl`, `idx_components_tenant_purl`, `idx_service_edges_tenant_source_app`, `idx_security_findings_tenant_app_sev`), scanning 250,000 component rows per page load wastes CPU on fleet totals that did not change between two clicks.

## Three rollup tables and an O(1) dirty flag

In `internal/server/db_dialect.go`, we added three tenant-scoped tables, enabled by default via `--enable-materialized-rollups=true` (`KARON_ENABLE_MATERIALIZED_ROLLUPS=true`):

```sql
CREATE TABLE IF NOT EXISTS fleet_overview_rollups (
    tenant_id TEXT PRIMARY KEY DEFAULT 'default',
    payload_json TEXT NOT NULL,
    dirty INTEGER NOT NULL DEFAULT 1,
    refreshed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_summary_rollups (
    tenant_id TEXT NOT NULL DEFAULT 'default',
    app_id TEXT NOT NULL,
    team TEXT NOT NULL DEFAULT '',
    environment TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL,
    refreshed_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, app_id)
);

CREATE TABLE IF NOT EXISTS topology_rollups (
    tenant_id TEXT PRIMARY KEY DEFAULT 'default',
    payload_json TEXT NOT NULL,
    dirty INTEGER NOT NULL DEFAULT 1,
    refreshed_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_app_summary_rollups_filter
    ON app_summary_rollups(tenant_id, environment, team);
```

Overview and topology rollups store one JSON row per tenant keyed by `tenant_id`. `app_summary_rollups` keeps one row per `(tenant_id, app_id)` with indexed `environment` and `team` columns, so filtered requests like `GET /api/v1/apps?env=prod&team=payments` still use an index scan in SQL instead of decoding all 200 applications in Go.

Write paths never recompute rollups inline. Whenever an agent posts a snapshot (`IngestSnapshot`), an engineer saves an OpenVEX statement, or OTel metrics arrive, the server calls `MarkRollupsDirty(ctx)` in `internal/server/rollups.go`. It increments an in-memory per-tenant generation counter (`s.rollupGen[tenantID]++`), clears cached expiry metadata, and runs two targeted invalidations:

```sql
UPDATE fleet_overview_rollups SET dirty = 1 WHERE tenant_id = ? AND dirty = 0;
UPDATE topology_rollups       SET dirty = 1 WHERE tenant_id = ? AND dirty = 0;
```

The `AND dirty = 0` predicate turns repeated invalidations during an ingest burst into zero-row updates on PostgreSQL, preventing dead-tuple churn on the rollup tables. On single-writer SQLite (`SetMaxOpenConns(1)`), an in-memory `rollupDirtyKnown[tenantID]` map short-circuits repeat SQL updates completely until the next refresh clears the flag.

## Preventing stale overwrites during concurrent ingestion

On-demand refresh has a classic race. Request A reads `dirty = 1` and starts a 1.2-second recomputation over 250,000 components. Halfway through, an agent uploads a snapshot containing a new CISA KEV and flips `dirty = 1`. Request A finishes its pre-snapshot computation and commits `dirty = 0`, pinning stale totals until another write happens.

`RefreshRollups` in `internal/server/rollups.go` prevents that with a monotonic generation counter (`rollupGlobalGen + rollupGen[tenantID]`) checked both before and after the transaction commit:

```go
genBefore := s.currentRollupGen(tenantID)

apps, err := s.listAppsDirect(ctx, "", "", "")
ov, err := s.getOverviewDirectWithApps(ctx, apps)
topo, earliestOTel, err := s.getServiceTopologyDirectWithApps(ctx, apps)

dirtyFlag := 0
if s.currentRollupGen(tenantID) != genBefore {
    dirtyFlag = 1
}

err = s.WithTenantTx(ctx, func(tx *sql.Tx) error {
    if _, err := s.txExec(ctx, tx, `
        INSERT INTO fleet_overview_rollups (tenant_id, payload_json, dirty, refreshed_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(tenant_id) DO UPDATE SET
            payload_json = excluded.payload_json,
            dirty = excluded.dirty,
            refreshed_at = excluded.refreshed_at
    `, tenantID, string(ovBytes), dirtyFlag, nowStr); err != nil {
        return fmt.Errorf("upsert fleet_overview_rollups: %w", err)
    }
    // ... clear + batch-insert app_summary_rollups and upsert topology_rollups ...
    return nil
})

// Re-check for any mutation that landed during the DB commit window.
if dirtyFlag != 0 || s.currentRollupGen(tenantID) != genBefore {
    _, _ = s.exec(ctx, `UPDATE fleet_overview_rollups SET dirty = 1 WHERE tenant_id = ?`, tenantID)
    _, _ = s.exec(ctx, `UPDATE topology_rollups SET dirty = 1 WHERE tenant_id = ?`, tenantID)
}
```

All three rollups compute from the same `apps` slice in a single pass and commit inside one `WithTenantTx` transaction. If a write lands during computation or during the commit window, the row immediately returns to `dirty = 1`.

Time-based expiration works without a polling loop. When `RefreshRollups` finishes cleanly, it caches the earliest active OpenTelemetry timestamp (`earliestOTelUpdatedAt`) and earliest VEX waiver expiration (`earliestVEXExpiry`) in `rollupMeta[tenantID]`. Reads call `isRollupMetaExpired` against `time.Now().UTC()` and `EffectiveOTelMetricsTTL()`. If the server restarted or another replica refreshed the table in Postgres, `isRollupMetaExpired` falls back to `refreshed_at` and fails closed when the timestamp is unparseable or older than the OTel TTL.

## PostgreSQL 16 FORCE ROW LEVEL SECURITY behind PgBouncer

Multi-tenant deployments run `karon-server --enable-postgres-rls=true`. All 26 tables in `TenantScopedTables` (`internal/server/tenant.go`), including the three rollup tables and `otel_service_metrics`, get four idempotent DDL statements:

```sql
ALTER TABLE fleet_overview_rollups ENABLE ROW LEVEL SECURITY;
ALTER TABLE fleet_overview_rollups FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS karon_tenant_isolation ON fleet_overview_rollups;
CREATE POLICY karon_tenant_isolation ON fleet_overview_rollups
    USING (tenant_id = COALESCE(NULLIF(current_setting('app.current_tenant', true), ''), 'default'))
    WITH CHECK (tenant_id = COALESCE(NULLIF(current_setting('app.current_tenant', true), ''), 'default'));
```

`FORCE ROW LEVEL SECURITY` closes a common Postgres footgun: without `FORCE`, the table owner bypasses RLS policies automatically.

Putting RLS behind PgBouncer in `pool_mode = transaction` breaks if you use session-scoped `SET app.current_tenant = '...'`, because PgBouncer hands the backend connection to another tenant on the next transaction. In `internal/server/db.go` and `internal/server/tenant.go`, every PostgreSQL read (`query`, `queryRow`) and write (`exec`, `WithTenantTx`) runs inside an explicit transaction that calls:

```go
func (s *Store) ApplyPostgresTenantSession(ctx context.Context, tx *sql.Tx) error {
    if s.dialect != dialectPostgres || tx == nil {
        return nil
    }
    tid := TenantFromContext(ctx)
    _, err := tx.ExecContext(ctx, `SELECT set_config('app.current_tenant', $1, true)`, tid)
    return err
}
```

Passing `true` as the third argument makes `set_config` equivalent to `SET LOCAL`. PostgreSQL wipes `app.current_tenant` on `COMMIT` or `ROLLBACK` before PgBouncer returns the backend to the pool. Single-row reads wrap `*sql.Row` in `tenantRow` (committing inside `Scan()`), and multi-row reads wrap `*sql.Rows` in `tenantRows` (committing on `Close()` or exhaustion in `Next()`).

### The FORCE RLS invalidation bug QA caught

`FORCE ROW LEVEL SECURITY` caught us once during internal QA (`docs/qa/v2.2.0-audit.md`, finding 4.2). Global CVE/KEV/EPSS catalog syncs call `MarkAllRollupsDirty(ctx)` to invalidate every tenant. Our first version ran `UPDATE fleet_overview_rollups SET dirty = 1 WHERE dirty = 0`. On SQLite that updated every row. On PostgreSQL 16 under `FORCE ROW LEVEL SECURITY`, `app.current_tenant` defaulted to `'default'`, so Postgres silently skipped every other tenant's rollup rows and left sibling tenants serving pre-sync CVE counts.

We fixed `MarkAllRollupsDirty` in `internal/server/rollups.go` to collect all known and listed tenants (`rollupGen`, `rollupMeta`, `rollupDirtyKnown`, plus `ListTenants(ctx)`) on Postgres and invalidate each inside its own `WithTenant(ctx, tid)` session. External multi-tenant control planes also get `MarkRollupsDirtyForTenants(ctx, tenantIDs)`.

### Prepared statements and advisory locks in PgBouncer

`deploy/pgbouncer/pgbouncer.ini` configures `pool_mode = transaction`, `max_client_conn = 2000`, `default_pool_size = 50`, `max_db_connections = 100`, `auth_type = scram-sha-256`, and TLS 1.3 on both hops (`client_tls_sslmode = require`, `server_tls_sslmode = verify-full`).

Two PgBouncer behaviors needed explicit handling. First, `RefreshRollups` and `IngestSnapshot` use `pgx/v5/stdlib` with `tx.PrepareContext` for batch inserts, so `pgbouncer.ini` sets `max_prepared_statements = 200` (PgBouncer 1.21+). On PgBouncer `< 1.21`, operators append `&default_query_exec_mode=simple_protocol` to `KARON_DB`. Second, `karon-server` uses session-level PostgreSQL advisory locks (`pg_try_advisory_lock`) so only one HA replica runs scheduled CVE syncs. Session advisory locks do not work in transaction pooling, so `pgbouncer.ini` exposes a separate `karon_session` alias (`pool_mode = session`) for background worker replicas while API and agent ingest use the transaction pool.

## Benchmarks at 10,000 hosts and 250,000 SBOM components

`internal/server/scale_bench_test.go` ships `TestEnterpriseScale10kHostsLatencyBudget` and `BenchmarkEnterprise10kHostsRollups`, invoked via `make bench-scale`. `seedBulkEnterpriseFleet` populates 10,000 hosts across five platforms (`kubernetes`, `vmware`, `bare-metal`, `aws-lambda`, `ibm-z`), 200 apps, 250,000 SBOM components (25 per host, with Log4Shell `CVE-2021-44228` marked KEV and loaded in memory on 5% of hosts), service edges, and 20 OpenTelemetry service metrics.

On an Apple M1 Max (`README.md` and `docs/qa/v2.2.0-audit.md`), seeding 10,000 hosts and 250,000 components took `4.837s`, and cold `RefreshRollups` across 200 apps took `1.296s`. Warm latencies across 20 iterations beat the `< 150 ms` p99 budget by wide margins:

| Operation (10,000 hosts, 250,000 SBOMs, 200 apps) | Baseline p99 (`README.md`) | QA Audit p50 / p99 | `go test -bench` | SLA Budget |
| --- | --- | --- | --- | --- |
| `GetOverview` | `60.6 us` | `31.0 us` / `76.7 us` | `57,675 ns/op` | `< 150 ms` |
| `ListApps` | `0.93 ms` | `815.2 us` / `1.69 ms` | `742,292 ns/op` | `< 150 ms` |
| `GetServiceTopology` | `0.74 ms` | `733.8 us` / `2.45 ms` | `605,292 ns/op` | `< 150 ms` |

Pass `KARON_TEST_POSTGRES_DSN` to run the same suite against live PostgreSQL 16 or PgBouncer (each run isolates itself in a fresh `scale10k_<timestamp>` tenant slug):

```bash
KARON_TEST_POSTGRES_DSN="postgres://karon:${KARON_DB_PASSWORD}@pgbouncer.internal:6432/karon?sslmode=require" \
  make bench-scale
```

Operators can inspect or pre-warm any tenant's rollups through the admin-only, SIEM-audited endpoints `GET /api/v1/admin/rollups/status` and `POST /api/v1/admin/rollups/refresh`.

## Honest trade-offs we accepted

### Strong consistency versus stale-while-revalidating

We chose on-demand refresh on dirty reads instead of serving stale rows while refreshing in the background. If 10,000 agents report every 5 minutes (around 33 snapshots per second), `dirty` flips to `1` continuously. The first UI load after an ingest pays the ~1.3s `RefreshRollups` cost, and concurrent readers on that replica queue behind `rollupRefreshMu`. Fleets with constant dashboard traffic during heavy ingest need either scheduled `POST /api/v1/admin/rollups/refresh` calls or an opt-in stale-while-revalidating window (such as 15 to 30 seconds).

### Write amplification and autovacuum tuning

Every `RefreshRollups` call deletes and re-inserts all rows for the active tenant in `app_summary_rollups` (200 rows in our 10k-host fixture). Combined with high-churn `components` and `processes` tables, PostgreSQL's default `autovacuum_vacuum_scale_factor = 0.20` lets dead tuples pile up. Our production profile in `deploy/pgbouncer/README.md` drops `autovacuum_vacuum_scale_factor` to `0.02` globally (`0.01` on `components` and `otel_service_metrics`), sets `autovacuum_naptime = 15s`, and raises `autovacuum_vacuum_cost_limit = 1000`.

### Per-replica expiry metadata and SQLite write limits

`rollupMeta` (`earliestOTelUpdatedAt`, `earliestVEXExpiry`) lives in process memory. When Replica A refreshes a rollup and Replica B serves a read, Replica B has no local `rollupMeta` entry and falls back to comparing `refreshed_at` against `OTelMetricsTTL`. That handles OTel staleness cleanly, while multi-replica VEX expiry still relies on write invalidation or periodic refreshes until `earliest_vex_expiry` becomes a persisted column. Similarly, keeping identical SQL on SQLite (`modernc.org/sqlite`) works well for single-node installs and CI, but SQLite's single writer connection (`SetMaxOpenConns(1)`) still caps ingest concurrency long before 10,000 live agents.

## Reproducing the numbers

All source files and the PgBouncer bundle live in the Apache-2.0 repository:

- Rollup engine and dirty-flag invalidation: [`internal/server/rollups.go`](https://github.com/karon-sh/karon/blob/main/internal/server/rollups.go)
- PostgreSQL 16 `FORCE ROW LEVEL SECURITY` DDL and `set_config` wrappers: [`internal/server/tenant.go`](https://github.com/karon-sh/karon/blob/main/internal/server/tenant.go) and [`internal/server/db.go`](https://github.com/karon-sh/karon/blob/main/internal/server/db.go)
- 10,000-host scale tests and benchmarks: [`internal/server/scale_bench_test.go`](https://github.com/karon-sh/karon/blob/main/internal/server/scale_bench_test.go)
- PgBouncer configuration and `postgresql.conf` tuning: [`deploy/pgbouncer/pgbouncer.ini`](https://github.com/karon-sh/karon/blob/main/deploy/pgbouncer/pgbouncer.ini) and [`deploy/pgbouncer/README.md`](https://github.com/karon-sh/karon/blob/main/deploy/pgbouncer/README.md)

```bash
git clone https://github.com/karon-sh/karon.git
cd karon
make bench-scale
```

- Repository: [https://github.com/karon-sh/karon](https://github.com/karon-sh/karon)
- Documentation: [https://karon.sh](https://karon.sh)
