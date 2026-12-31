import type { CBOMAlgorithmBreakdown, CBOMPriorityMigration } from '../../../lib';
import { EnvBadge, QuantumStatusBadge, ReachabilityBadge, SeverityBadge } from '../../../components/ui';
import { EO14412CategoryBadge, EO14412TierBadge, InternetExposedBadge } from './CbomBadges';

const ALGO_BAR_COLORS: Record<string, string> = {
  quantum_safe: 'bg-emerald-500',
  weak_classic: 'bg-rose-500',
};

function formatOtelRps(rps?: number): string | null {
  if (!rps || rps <= 0) return null;
  return rps >= 10 ? `${Math.round(rps)} rps` : `${rps.toFixed(1)} rps`;
}

function PriorityMigrationItem({
  m,
  onSelectApp,
}: {
  m: CBOMPriorityMigration;
  onSelectApp?: (appId: string) => void;
}) {
  const rpsLabel = formatOtelRps(m.otel_rps);
  return (
    <div className="space-y-1.5 px-5 py-3.5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] font-bold text-slate-300">
            #{m.priority}
          </span>
          <SeverityBadge severity={m.severity} />
          {onSelectApp && m.app_id ? (
            <button
              onClick={() => onSelectApp(m.app_id)}
              className="font-semibold text-indigo-300 hover:underline"
            >
              {m.app_name || m.app_id}
            </button>
          ) : (
            <span className="font-semibold text-white">{m.app_name || m.app_id}</span>
          )}
          <EnvBadge env={m.environment} />
          {m.internet_exposed ? (
            <InternetExposedBadge exposed={true} />
          ) : (
            <ReachabilityBadge reachability={m.exposure} />
          )}
          <span className="rounded border border-slate-700 bg-slate-950/70 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-400">
            {m.asset_type}
          </span>
          <EO14412TierBadge tier={m.eo14412_tier} guidance={m.eo14412_guidance} />
          <EO14412CategoryBadge category={m.eo14412_category} />
          {rpsLabel && (
            <span className="inline-flex items-center rounded border border-cyan-500/35 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-cyan-200">
              OTel {rpsLabel}
            </span>
          )}
        </div>
        <QuantumStatusBadge status={m.quantum_status} />
      </div>
      <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-300">
        <span>{m.target}</span>
        <span className="text-slate-600">·</span>
        <span className="text-amber-300">{m.current_crypto}</span>
      </div>
      <p className="text-slate-300">{m.reason}</p>
      <div className="rounded-lg border border-emerald-500/20 bg-emerald-950/15 px-3 py-1.5 text-[11px] text-emerald-200">
        Action: {m.recommendation}
      </div>
    </div>
  );
}

interface Props {
  algorithms: CBOMAlgorithmBreakdown[];
  maxAlgoCount: number;
  migrations: CBOMPriorityMigration[];
  onSelectApp?: (appId: string) => void;
}

export function CbomAnalyticsGrid({ algorithms, maxAlgoCount, migrations, onSelectApp }: Props) {
  return (
    <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 xl:col-span-5">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
          <h3 className="text-sm font-semibold text-white">Algorithm &amp; Key-Size Breakdown</h3>
          <span className="font-mono text-[11px] text-slate-400">{algorithms.length} distinct</span>
        </div>
        <div className="divide-y divide-slate-800/70 p-4">
          {algorithms.length === 0 ? (
            <div className="py-6 text-center text-xs text-slate-500">No certificate key algorithms recorded yet.</div>
          ) : (
            algorithms.map((algo, idx) => {
              const pct = Math.max(6, Math.round(((algo.count || 0) / maxAlgoCount) * 100));
              const barColor = ALGO_BAR_COLORS[algo.quantum_status] || 'bg-amber-400';
              return (
                <div key={`${algo.algorithm}-${algo.quantum_status}-${idx}`} className="py-3 first:pt-0 last:pb-0">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-semibold text-slate-100">{algo.algorithm || 'UNKNOWN'}</span>
                      {algo.key_size_bits > 0 && (
                        <span className="font-mono text-[10px] text-slate-400">{algo.key_size_bits}-bit</span>
                      )}
                      <QuantumStatusBadge status={algo.quantum_status} />
                    </div>
                    <span className="font-mono font-bold text-slate-200">{algo.count}</span>
                  </div>
                  <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                    <div className={`h-full rounded-full ${barColor}`} style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/60 xl:col-span-7">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
          <h3 className="text-sm font-semibold text-white">
            Priority PQC &amp; Weak-Crypto Migration Queue ({migrations.length})
          </h3>
          <span className="text-[11px] text-slate-400">Ranked by exposure, tier &amp; crypto risk</span>
        </div>
        <div className="divide-y divide-slate-800/70">
          {migrations.length === 0 ? (
            <div className="px-5 py-8 text-center text-xs text-emerald-300">
              Zero weak classical or urgent PQC migration items detected in your current scope.
            </div>
          ) : (
            migrations.slice(0, 10).map((m) => (
              <PriorityMigrationItem
                key={`${m.priority}-${m.app_id}-${m.target}`}
                m={m}
                onSelectApp={onSelectApp}
              />
            ))
          )}
        </div>
      </div>
    </div>
  );
}
