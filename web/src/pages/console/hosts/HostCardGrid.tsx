import type { HostSummary } from '../../../lib';
import { EOLBadge, PlatformBadge, RuntimeBadge } from '../../../components/ui';

function formatHostSpecs(h: HostSummary): string {
  const cpus = h.cpus ?? 0;
  const mem = h.memory_mb ?? 0;
  return cpus > 0 || mem > 0 ? `${cpus} vCPU · ${(mem / 1024).toFixed(1)} GB` : 'Serverless (managed)';
}

function HostCard({ host: h }: { host: HostSummary }) {
  const runtimes = h.runtimes || [];
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
      <div className="flex items-start justify-between gap-2">
        <div>
          <div className="flex items-center gap-2">
            <h3 className="font-mono text-sm font-bold text-white">{h.hostname}</h3>
            <PlatformBadge platform={h.platform} />
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-300">
            <span>
              {h.os_name} {h.os_version}
            </span>
            <EOLBadge status={h.os_eol_status} date={h.os_eol_date} />
          </div>
        </div>
        {h.vuln_count > 0 ? (
          <span className="rounded-md border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 font-mono text-xs font-semibold text-rose-300">
            {h.vuln_count} CVEs
          </span>
        ) : (
          <span className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-xs text-emerald-300">
            Clean
          </span>
        )}
      </div>

      <div className="mt-3 grid grid-cols-2 gap-2 rounded-lg bg-slate-950/70 p-3 text-xs">
        <div>
          <span className="text-slate-500">Kernel:</span>{' '}
          <span className="font-mono text-slate-300">{h.kernel_version || '—'}</span>
        </div>
        <div>
          <span className="text-slate-500">Arch:</span> <span className="font-mono text-slate-300">{h.arch}</span>
        </div>
        <div>
          <span className="text-slate-500">Specs:</span>{' '}
          <span className="text-slate-300">{formatHostSpecs(h)}</span>
        </div>
        <div>
          <span className="text-slate-500">IPs:</span>{' '}
          <span className="font-mono text-slate-300">{(h.ip_addresses || []).join(', ') || '—'}</span>
        </div>
        {h.k8s_namespace && (
          <div className="col-span-2">
            <span className="text-slate-500">K8s Pod:</span>{' '}
            <span className="font-mono text-sky-300">
              {h.k8s_namespace}/{h.k8s_pod}
            </span>
            {h.k8s_node && <span className="ml-2 text-slate-500">({h.k8s_node})</span>}
          </div>
        )}
      </div>

      <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap gap-1.5">
          {runtimes.map((r) => (
            <RuntimeBadge key={r} label={r} />
          ))}
          {runtimes.length === 0 && <span className="text-xs text-slate-500">No active runtimes</span>}
        </div>
        <span className="text-[11px] text-slate-500">
          {h.app_count} app · {h.process_count} proc
        </span>
      </div>
    </div>
  );
}

interface Props {
  totalCount: number;
  platforms: string[];
  platform: string;
  filtered: HostSummary[];
  onSelectPlatform: (pl: string) => void;
}

export function HostCardGrid({ totalCount, platforms, platform, filtered, onSelectPlatform }: Props) {
  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <button
          onClick={() => onSelectPlatform('all')}
          className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
            platform === 'all'
              ? 'bg-indigo-600 text-white'
              : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
          }`}
        >
          All Platforms ({totalCount})
        </button>
        {platforms.map((pl) => (
          <button
            key={pl}
            onClick={() => onSelectPlatform(pl)}
            className={`rounded-lg px-3 py-1.5 font-mono text-xs font-medium transition ${
              platform === pl
                ? 'bg-indigo-600 text-white'
                : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
            }`}
          >
            {pl}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {filtered.map((h) => (
          <HostCard key={h.id} host={h} />
        ))}
      </div>
      {filtered.length === 0 && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-10 text-center text-sm text-slate-500">
          No hosts matched this platform filter in your current scope.
        </div>
      )}
    </>
  );
}
