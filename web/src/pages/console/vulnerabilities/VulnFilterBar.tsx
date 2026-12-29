import { Download, Search } from 'lucide-react';
import { api } from '../../../lib';

const SEVERITY_FILTERS = ['ALL', 'EXPLOITABLE', 'KEV', 'LOADED', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const;

function pillClass(sev: string, active: boolean): string {
  const isDanger = sev === 'KEV' || sev === 'EXPLOITABLE';
  if (active) {
    if (isDanger) return 'bg-rose-600 text-white';
    if (sev === 'LOADED') return 'bg-emerald-600 text-white';
    return 'bg-indigo-600 text-white';
  }
  if (isDanger) return 'border border-rose-500/40 bg-rose-950/30 text-rose-300 hover:bg-rose-900/40';
  if (sev === 'LOADED') return 'border border-emerald-500/40 bg-emerald-950/30 text-emerald-300 hover:bg-emerald-900/40';
  return 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800';
}

interface Props {
  search: string;
  sevFilter: string;
  kevCount: number;
  exploitableCount: number;
  loadedCount: number;
  onSearchChange: (val: string) => void;
  onSevFilterChange: (val: string) => void;
}

export function VulnFilterBar({
  search,
  sevFilter,
  kevCount,
  exploitableCount,
  loadedCount,
  onSearchChange,
  onSevFilterChange,
}: Props) {
  const labels: Record<string, string> = {
    KEV: `CISA KEV (${kevCount})`,
    EXPLOITABLE: `Exploitable (${exploitableCount})`,
    LOADED: `Loaded in Memory (${loadedCount})`,
  };

  return (
    <div className="flex flex-wrap items-center gap-3">
      <div className="relative min-w-[240px] flex-1">
        <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
        <input
          type="text"
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
          placeholder="Search CVE ID, package (e.g. log4j, axios), or affected app..."
          className="w-full rounded-lg border border-slate-800 bg-slate-900 py-2 pl-9 pr-3 text-sm text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
        />
      </div>
      <div className="flex flex-wrap items-center gap-1.5">
        {SEVERITY_FILTERS.map((sev) => (
          <button
            key={sev}
            onClick={() => onSevFilterChange(sev)}
            className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${pillClass(sev, sevFilter === sev)}`}
          >
            {labels[sev] || sev}
          </button>
        ))}
        <a
          href={api.getOpenVEXUrl()}
          download="karon-openvex.json"
          className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-950/25 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-950/50"
        >
          <Download className="h-3.5 w-3.5" /> Export OpenVEX
        </a>
      </div>
    </div>
  );
}
