import { useEffect, useMemo, useState } from 'react';
import { Activity, AlertTriangle, Building2, Database, GitFork } from 'lucide-react';
import { api } from '../../lib';
import type { AppSummary, ServiceTopologyResponse } from '../../lib';
import { DependencyGraph } from './landscape/DependencyGraph';
import { DomainMatrixView } from './landscape/DomainMatrixView';

interface Props {
  apps: AppSummary[];
  onSelectApp: (appId: string) => void;
}

function groupAppsByDomain(apps: AppSummary[]): [string, AppSummary[]][] {
  const grouped = new Map<string, AppSummary[]>();
  for (const app of apps) {
    const domain = app.business_unit?.trim() || 'Unassigned / General';
    const list = grouped.get(domain) || [];
    list.push(app);
    grouped.set(domain, list);
  }
  return Array.from(grouped.entries()).sort((a, b) => a[0].localeCompare(b[0]));
}

export function LandscapeMapPage({ apps, onSelectApp }: Props) {
  const [mode, setMode] = useState<'domains' | 'graph'>('domains');
  const [topo, setTopo] = useState<ServiceTopologyResponse | null>(null);
  const [topoLoading, setTopoLoading] = useState(true);
  const [topoError, setTopoError] = useState('');

  useEffect(() => {
    let cancelled = false;
    setTopoLoading(true);
    setTopoError('');
    api
      .getTopology()
      .then((res) => {
        if (!cancelled) setTopo(res);
      })
      .catch((e) => {
        if (!cancelled) {
          setTopo(null);
          setTopoError(String(e));
        }
      })
      .finally(() => {
        if (!cancelled) setTopoLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [apps]);

  const domains = useMemo(() => groupAppsByDomain(apps), [apps]);
  const attackPathCount = topo?.attack_paths?.length || 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/50 px-4 py-3 text-xs text-slate-400">
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => setMode('domains')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              mode === 'domains' ? 'bg-indigo-600 text-white' : 'bg-slate-950 text-slate-300 hover:bg-slate-800'
            }`}
          >
            <Building2 className="h-3.5 w-3.5" /> Business Domain Matrix ({domains.length})
          </button>
          <button
            onClick={() => setMode('graph')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              mode === 'graph' ? 'bg-indigo-600 text-white' : 'bg-slate-950 text-slate-300 hover:bg-slate-800'
            }`}
          >
            <GitFork className="h-3.5 w-3.5" /> Live Dependency &amp; Attack-Path Graph
            {attackPathCount > 0 && (
              <span className="rounded bg-rose-600/80 px-1.5 py-0.5 font-mono text-[10px] text-white">
                {attackPathCount} paths
              </span>
            )}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {topo && (
            <>
              {(topo.otel_correlated_count ?? 0) > 0 && (
                <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-emerald-300">
                  <Activity className="h-3.5 w-3.5" /> {topo.otel_correlated_count} OTel Traffic Correlated
                </span>
              )}
              <span className="inline-flex items-center gap-1 font-mono text-cyan-300">
                <Database className="h-3.5 w-3.5" /> {topo.datastore_count} datastores
              </span>
              <span className="inline-flex items-center gap-1 font-mono text-rose-300">
                <AlertTriangle className="h-3.5 w-3.5" /> {topo.total_edges} live TCP edges
              </span>
            </>
          )}
        </div>
      </div>

      {mode === 'graph' && topoLoading && !topo && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-xs text-slate-400">
          Loading live service dependency &amp; attack-path graph...
        </div>
      )}

      {mode === 'graph' && topoError && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
          Failed to load topology graph: {topoError}
        </div>
      )}

      {mode === 'graph' && topo && <DependencyGraph topo={topo} onSelectApp={onSelectApp} />}

      {mode === 'domains' && <DomainMatrixView domains={domains} onSelectApp={onSelectApp} />}
    </div>
  );
}
