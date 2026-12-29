import type { CountItem, OverviewResponse } from '../../lib';
import { OverviewActionQueue } from './overview/OverviewActionQueue';
import { OverviewKpiCards } from './overview/OverviewKpiCards';
import { OverviewRiskBanner } from './overview/OverviewRiskBanner';
import { OverviewTopAppsTable } from './overview/OverviewTopAppsTable';

interface Props {
  data: OverviewResponse;
  onSelectApp: (appId: string) => void;
  onNavigate: (tab: string) => void;
}

function BarList({
  title,
  items,
  barColor,
  emptyText,
}: {
  title: string;
  items: CountItem[];
  barColor: string;
  emptyText: string;
}) {
  const max = Math.max(1, ...(items || []).map((i) => i.count));
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
      <h3 className="mb-4 text-sm font-semibold text-slate-200">{title}</h3>
      {!items || items.length === 0 ? (
        <p className="text-xs text-slate-500">{emptyText}</p>
      ) : (
        <div className="space-y-3">
          {items.map((item) => (
            <div key={item.label} className="space-y-1">
              <div className="flex items-center justify-between text-xs">
                <span className="truncate font-mono text-slate-300" title={item.label}>
                  {item.label}
                </span>
                <span className="ml-2 font-mono font-semibold text-slate-400">{item.count}</span>
              </div>
              <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className={`h-full rounded-full ${barColor}`}
                  style={{ width: `${Math.max(6, Math.round((item.count / max) * 100))}%` }}
                />
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export function OverviewPage({ data, onSelectApp, onNavigate }: Props) {
  return (
    <div className="space-y-6">
      <OverviewKpiCards data={data} onNavigate={onNavigate} />
      <OverviewActionQueue data={data} onNavigate={onNavigate} />
      <OverviewRiskBanner data={data} onNavigate={onNavigate} />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <BarList
          title="Live Runtime Versions"
          items={data.runtime_breakdown || []}
          barColor="bg-gradient-to-r from-indigo-500 to-cyan-400"
          emptyText="Run karon-agent to discover live runtimes."
        />
        <BarList
          title="Operating Systems"
          items={data.os_breakdown || []}
          barColor="bg-gradient-to-r from-emerald-500 to-teal-400"
          emptyText="No OS inventory reported yet."
        />
        <BarList
          title="Infrastructure Platforms"
          items={data.platform_breakdown || []}
          barColor="bg-gradient-to-r from-amber-500 to-orange-400"
          emptyText="No hosting platforms reported yet."
        />
      </div>

      <OverviewTopAppsTable
        apps={data.top_vulnerable_apps || []}
        onSelectApp={onSelectApp}
        onViewAll={() => onNavigate('apps')}
      />
    </div>
  );
}
