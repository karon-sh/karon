import { Boxes, Cpu, Layers, Server, ShieldAlert } from 'lucide-react';
import type { OverviewResponse } from '../../../lib';

interface Props {
  data: OverviewResponse;
  onNavigate: (tab: string) => void;
}

export function OverviewKpiCards({ data, onNavigate }: Props) {
  const crit = data.severity_counts?.CRITICAL || 0;
  const high = data.severity_counts?.HIGH || 0;
  const med = data.severity_counts?.MEDIUM || 0;
  const low = data.severity_counts?.LOW || 0;

  return (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
      <button
        onClick={() => onNavigate('apps')}
        className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-left transition hover:border-indigo-500/40"
      >
        <div className="flex items-center justify-between text-slate-400">
          <span className="text-xs font-medium uppercase tracking-wider">Applications</span>
          <Boxes className="h-4 w-4 text-indigo-400" />
        </div>
        <div className="mt-2 text-3xl font-bold text-white">{data.total_apps}</div>
        <div className="mt-1 text-xs text-slate-400">
          {(data.env_breakdown || []).map((e) => `${e.count} ${e.label}`).join(' · ') || 'No apps yet'}
        </div>
      </button>

      <button
        onClick={() => onNavigate('hosts')}
        className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-left transition hover:border-sky-500/40"
      >
        <div className="flex items-center justify-between text-slate-400">
          <span className="text-xs font-medium uppercase tracking-wider">Hosts & Nodes</span>
          <Server className="h-4 w-4 text-sky-400" />
        </div>
        <div className="mt-2 text-3xl font-bold text-white">{data.total_hosts}</div>
        <div className="mt-1 text-xs text-slate-400">
          {(data.platform_breakdown || []).map((p) => `${p.count} ${p.label}`).join(' · ') || 'No hosts yet'}
        </div>
      </button>

      <button
        onClick={() => onNavigate('runtimes')}
        className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-left transition hover:border-emerald-500/40"
      >
        <div className="flex items-center justify-between text-slate-400">
          <span className="text-xs font-medium uppercase tracking-wider">Live Processes</span>
          <Cpu className="h-4 w-4 text-emerald-400" />
        </div>
        <div className="mt-2 text-3xl font-bold text-white">{data.total_processes}</div>
        <div className="mt-1 text-xs text-slate-400">
          {(data.runtime_breakdown || []).length} runtime versions
        </div>
      </button>

      <button
        onClick={() => onNavigate('components')}
        className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-left transition hover:border-cyan-500/40"
      >
        <div className="flex items-center justify-between text-slate-400">
          <span className="text-xs font-medium uppercase tracking-wider">SBOM Libraries</span>
          <Layers className="h-4 w-4 text-cyan-400" />
        </div>
        <div className="mt-2 text-3xl font-bold text-white">{data.total_components}</div>
        <div className="mt-1 text-xs text-slate-400">OS, runtime & app deps</div>
      </button>

      <button
        onClick={() => onNavigate('vulnerabilities')}
        className="rounded-xl border border-rose-500/30 bg-rose-950/20 p-4 text-left transition hover:border-rose-500/60"
      >
        <div className="flex items-center justify-between text-rose-300">
          <span className="text-xs font-medium uppercase tracking-wider">Active CVEs</span>
          <ShieldAlert className="h-4 w-4 text-rose-400" />
        </div>
        <div className="mt-2 flex items-baseline gap-2">
          <span className="text-3xl font-bold text-white">{data.unique_cves}</span>
          {(data.kev_count || 0) > 0 && (
            <span className="rounded border border-rose-400/70 bg-rose-600/25 px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase text-rose-200">
              {data.kev_count} KEV
            </span>
          )}
        </div>
        <div className="mt-1 flex items-center gap-2 font-mono text-xs">
          <span className="text-rose-400">{crit}C</span>
          <span className="text-orange-400">{high}H</span>
          <span className="text-amber-400">{med}M</span>
          <span className="text-sky-400">{low}L</span>
        </div>
      </button>
    </div>
  );
}
