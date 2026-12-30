import { useState } from 'react';
import { Activity, Check, Copy, Database, RefreshCw } from 'lucide-react';
import { api } from '../../../lib';
import type { OTelServiceMetric, OTelServicesResponse, RollupStatusResponse } from '../../../lib';
import { TrafficBadges } from '../landscape/TrafficBadges';

const OTEL_INGEST_SNIPPET = `# Push live OpenTelemetry / OTLP service traffic metrics to Karon:
curl -sS -X POST https://karon.internal:8080/api/v1/otel/metrics \\
  -H "Authorization: Bearer \${KARON_INGEST_API_KEY}" \\
  -H "Content-Type: application/json" \\
  -d '{
    "services": [
      {
        "service_name": "checkout-api",
        "environment": "prod",
        "rps": 1420,
        "error_rate_pct": 1.2,
        "p95_latency_ms": 48
      }
    ]
  }'`;

function formatTTL(ttlSeconds?: number): string {
  if (!ttlSeconds || ttlSeconds <= 0) return '60m';
  if (ttlSeconds < 60) return `${ttlSeconds}s`;
  const mins = Math.round(ttlSeconds / 60);
  return `${mins}m`;
}

function sortTopServices(services: OTelServiceMetric[]): OTelServiceMetric[] {
  return [...services].sort((a, b) => {
    const aCorr = a.app_id ? 1 : 0;
    const bCorr = b.app_id ? 1 : 0;
    if (bCorr !== aCorr) return bCorr - aCorr;
    return (b.rps || 0) - (a.rps || 0);
  });
}

interface Props {
  otelServices: OTelServicesResponse | null;
  rollupStatus: RollupStatusResponse | null;
  canAdmin: boolean;
  copiedKey: string;
  onCopy: (key: string, text: string) => void;
  onRollupStatusUpdated: (status: RollupStatusResponse) => void;
  onRefreshAudit: () => void;
}

export function OtelAndRollupsPanel({
  otelServices,
  rollupStatus,
  canAdmin,
  copiedKey,
  onCopy,
  onRollupStatusUpdated,
  onRefreshAudit,
}: Props) {
  const [refreshing, setRefreshing] = useState(false);
  const [refreshMsg, setRefreshMsg] = useState('');
  const [refreshErr, setRefreshErr] = useState('');

  const topServices = sortTopServices(otelServices?.services || []).slice(0, 8);
  const correlatedCount = otelServices?.correlated_count ?? 0;
  const highTrafficCount = otelServices?.high_traffic_count ?? 0;
  const totalServices = otelServices?.total ?? 0;

  const handleRefreshRollups = async () => {
    if (!canAdmin) return;
    setRefreshing(true);
    setRefreshMsg('');
    setRefreshErr('');
    try {
      const updated = await api.refreshRollups();
      onRollupStatusUpdated(updated);
      const dur = updated.refresh_duration_ms;
      const durText = dur !== undefined && dur !== null ? ` in ${dur} ms` : '';
      setRefreshMsg(
        `Materialized rollups refreshed${durText} (${updated.app_rollup_count} app rollup${
          updated.app_rollup_count === 1 ? '' : 's'
        }).`
      );
      onRefreshAudit();
    } catch (e) {
      setRefreshErr(String(e));
    } finally {
      setRefreshing(false);
    }
  };

  return (
    <div className="space-y-4 rounded-xl border border-emerald-500/35 bg-slate-900/60 p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <Activity className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-sm font-bold text-white">
                OpenTelemetry Traffic Correlation &amp; Fleet Scale Rollups
              </h3>
              <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] uppercase text-emerald-200">
                OTLP/HTTP + Materialized Cache
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Correlate live OpenTelemetry request rate (RPS), error rate, and p95 latency from{' '}
              <code className="text-slate-300">POST /api/v1/otel/metrics</code> directly onto topology nodes and
              blast-radius attack paths so high-traffic production services float to the top.
            </p>
          </div>
        </div>

        <button
          onClick={() => onCopy('otel-metrics', OTEL_INGEST_SNIPPET)}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          {copiedKey === 'otel-metrics' ? (
            <Check className="h-3.5 w-3.5 text-emerald-400" />
          ) : (
            <Copy className="h-3.5 w-3.5" />
          )}
          {copiedKey === 'otel-metrics' ? 'Copied' : 'Copy OTel Ingest Snippet'}
        </button>
      </div>

      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
        <div className="rounded-lg border border-slate-800 bg-slate-950/75 px-3 py-2.5">
          <div className="text-[10px] uppercase text-slate-400">Correlated OTel Services</div>
          <div className="mt-0.5 flex items-baseline gap-2">
            <span className="font-mono text-lg font-bold text-emerald-200">{correlatedCount}</span>
            <span className="font-mono text-[11px] text-slate-500">of {totalServices} ingested</span>
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-950/75 px-3 py-2.5">
          <div className="text-[10px] uppercase text-slate-400">High-Traffic Services</div>
          <div className="mt-0.5 flex items-baseline gap-2">
            <span className="font-mono text-lg font-bold text-cyan-200">{highTrafficCount}</span>
            <span className="font-mono text-[11px] text-slate-500">&ge; 100 req/s</span>
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-950/75 px-3 py-2.5">
          <div className="text-[10px] uppercase text-slate-400">OTel Metric TTL Window</div>
          <div className="mt-0.5 font-mono text-lg font-bold text-white">
            {formatTTL(otelServices?.ttl_seconds)}
          </div>
        </div>
      </div>

      {topServices.length > 0 ? (
        <div className="space-y-2">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Top Correlated OTel Services ({topServices.length})
          </div>
          <div className="divide-y divide-slate-800/80 overflow-hidden rounded-lg border border-slate-800 bg-slate-950/75">
            {topServices.map((svc) => (
              <div
                key={`${svc.service_name}-${svc.environment || ''}-${svc.app_id || ''}`}
                className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-xs"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono font-semibold text-white">{svc.service_name}</span>
                  {svc.app_name || svc.app_id ? (
                    <span className="rounded border border-indigo-500/35 bg-indigo-500/15 px-1.5 py-0.5 font-mono text-[10px] text-indigo-200">
                      {svc.app_name || svc.app_id}
                    </span>
                  ) : (
                    <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                      uncorrelated
                    </span>
                  )}
                  {svc.team && (
                    <span className="font-mono text-[10px] text-slate-400">{svc.team}</span>
                  )}
                  {svc.environment && (
                    <span className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                      {svc.environment}
                    </span>
                  )}
                </div>
                <TrafficBadges
                  rps={svc.rps}
                  errorRatePct={svc.error_rate_pct}
                  p95LatencyMs={svc.p95_latency_ms}
                  trafficTier={svc.traffic_tier}
                />
              </div>
            ))}
          </div>
        </div>
      ) : (
        <div className="rounded-lg border border-slate-800 bg-slate-950/70 px-3.5 py-2.5 text-xs text-slate-400">
          No active OpenTelemetry service metrics ingested yet. Push OTLP/HTTP or simplified traffic JSON to{' '}
          <code className="text-slate-300">POST /api/v1/otel/metrics</code>.
        </div>
      )}

      <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3.5 font-mono text-[11px] text-emerald-200">
        {OTEL_INGEST_SNIPPET}
      </pre>

      {canAdmin && rollupStatus && (
        <div className="space-y-3 rounded-lg border border-cyan-500/35 bg-slate-950/80 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <Database className="h-4 w-4 text-cyan-400" />
              <span className="text-xs font-bold text-white">Materialized Fleet Scale Rollups</span>
              <span
                className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${
                  rollupStatus.enabled
                    ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200'
                    : 'border-slate-700 bg-slate-900 text-slate-400'
                }`}
              >
                {rollupStatus.enabled ? 'Enabled' : 'Disabled'}
              </span>
              <span
                className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${
                  rollupStatus.dirty
                    ? 'border-amber-500/40 bg-amber-500/15 text-amber-200'
                    : 'border-cyan-500/40 bg-cyan-500/15 text-cyan-200'
                }`}
              >
                {rollupStatus.dirty ? 'Dirty' : 'Fresh'}
              </span>
            </div>

            <button
              onClick={handleRefreshRollups}
              disabled={refreshing}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-cyan-500 disabled:cursor-not-allowed disabled:opacity-45"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
              {refreshing ? 'Refreshing Rollups...' : 'Refresh Materialized Rollups'}
            </button>
          </div>

          <div className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-3">
            <div className="rounded-md border border-slate-800 bg-slate-900/70 px-3 py-2">
              <div className="text-[10px] uppercase text-slate-400">App Rollup Count</div>
              <div className="mt-0.5 font-mono text-sm font-bold text-white">
                {rollupStatus.app_rollup_count}
              </div>
            </div>
            <div className="rounded-md border border-slate-800 bg-slate-900/70 px-3 py-2">
              <div className="text-[10px] uppercase text-slate-400">Last Refreshed At</div>
              <div className="mt-0.5 truncate font-mono text-[11px] text-slate-200">
                {rollupStatus.refreshed_at || 'Not yet materialized'}
              </div>
            </div>
            <div className="rounded-md border border-slate-800 bg-slate-900/70 px-3 py-2">
              <div className="text-[10px] uppercase text-slate-400">Cached Views</div>
              <div className="mt-0.5 font-mono text-[11px] text-cyan-200">
                Overview: {rollupStatus.overview_cached ? 'Hit' : 'Cold'} · Topology:{' '}
                {rollupStatus.topology_cached ? 'Hit' : 'Cold'}
              </div>
            </div>
          </div>

          {refreshMsg && <p className="text-xs text-emerald-300">{refreshMsg}</p>}
          {refreshErr && <p className="text-xs text-rose-300">{refreshErr}</p>}
        </div>
      )}
    </div>
  );
}
