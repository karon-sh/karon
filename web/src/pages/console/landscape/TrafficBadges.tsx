import { Activity } from 'lucide-react';

const rpsFormatter = new Intl.NumberFormat('en-US', { maximumFractionDigits: 1 });
const msFormatter = new Intl.NumberFormat('en-US', { maximumFractionDigits: 1 });

export function formatRps(rps: number): string {
  return `${rpsFormatter.format(rps)} req/s`;
}

export function formatErrorPct(errPct: number): string {
  return `${Number(errPct.toFixed(1))}% err`;
}

export function formatLatencyMs(ms: number): string {
  return `p95 ${msFormatter.format(ms)}ms`;
}

export function getTrafficTierMeta(tier?: string): { label: string; cls: string } | null {
  switch ((tier || '').toLowerCase()) {
    case 'high':
      return {
        label: 'HIGH TRAFFIC',
        cls: 'border-emerald-500/45 bg-emerald-500/15 text-emerald-200',
      };
    case 'active':
      return {
        label: 'ACTIVE',
        cls: 'border-cyan-500/45 bg-cyan-500/15 text-cyan-200',
      };
    case 'idle':
      return {
        label: 'IDLE',
        cls: 'border-slate-700 bg-slate-800/80 text-slate-300',
      };
    default:
      return null;
  }
}

export function TrafficBadges({
  rps,
  errorRatePct,
  p95LatencyMs,
  trafficTier,
}: {
  rps?: number | null;
  errorRatePct?: number | null;
  p95LatencyMs?: number | null;
  trafficTier?: string;
}) {
  const hasRps = rps !== undefined && rps !== null;
  const tierMeta = getTrafficTierMeta(trafficTier);
  if (!hasRps && !tierMeta) {
    return null;
  }

  const hasError = errorRatePct !== undefined && errorRatePct !== null && errorRatePct > 0;
  const hasLatency = p95LatencyMs !== undefined && p95LatencyMs !== null && p95LatencyMs > 0;
  const highErr = hasError && errorRatePct >= 5;

  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      {tierMeta && (
        <span
          className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase ${tierMeta.cls}`}
        >
          {tierMeta.label}
        </span>
      )}
      {hasRps && (
        <span className="inline-flex items-center gap-1 rounded border border-emerald-500/35 bg-emerald-950/50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-200">
          <Activity className="h-3 w-3 text-emerald-400" />
          {formatRps(rps)}
        </span>
      )}
      {hasError && (
        <span
          className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
            highErr
              ? 'border-rose-500/45 bg-rose-500/20 text-rose-200'
              : 'border-amber-500/40 bg-amber-500/15 text-amber-200'
          }`}
        >
          {formatErrorPct(errorRatePct)}
        </span>
      )}
      {hasLatency && (
        <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
          {formatLatencyMs(p95LatencyMs)}
        </span>
      )}
    </span>
  );
}
