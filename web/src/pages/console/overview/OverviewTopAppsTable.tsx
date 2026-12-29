import { AlertTriangle } from 'lucide-react';
import type { AppSummary } from '../../../lib';
import { AgeBadge, EnvBadge, PlatformBadge, RuntimeBadge, ShadowBadge, VulnCountPills } from '../../../components/ui';

interface Props {
  apps: AppSummary[];
  onSelectApp: (appId: string) => void;
  onViewAll: () => void;
}

export function OverviewTopAppsTable({ apps, onSelectApp, onViewAll }: Props) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60">
      <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
        <div className="flex items-center gap-2">
          <AlertTriangle className="h-4 w-4 text-rose-400" />
          <h3 className="text-sm font-semibold text-slate-100">Highest-Risk Applications</h3>
        </div>
        <button onClick={onViewAll} className="text-xs font-medium text-indigo-400 hover:text-indigo-300">
          View all applications →
        </button>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-800 text-xs uppercase text-slate-400">
            <tr>
              <th className="px-5 py-3">Application</th>
              <th className="px-5 py-3">Team / Owner</th>
              <th className="px-5 py-3">Runtimes</th>
              <th className="px-5 py-3">Platforms</th>
              <th className="px-5 py-3">CVEs</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {apps.map((app) => (
              <tr
                key={app.id}
                onClick={() => onSelectApp(app.id)}
                className="cursor-pointer transition hover:bg-slate-800/40"
              >
                <td className="px-5 py-3.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-slate-100">{app.name}</span>
                    <EnvBadge env={app.environment} />
                    {app.has_eol && (
                      <span className="rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-rose-300">
                        EOL
                      </span>
                    )}
                    {app.has_shadow && <ShadowBadge />}
                    {(app.oldest_artifact_days || 0) >= 365 && <AgeBadge days={app.oldest_artifact_days} />}
                  </div>
                  {app.business_unit && <div className="mt-0.5 text-xs text-slate-500">{app.business_unit}</div>}
                </td>
                <td className="px-5 py-3.5 text-xs text-slate-300">
                  <div>{app.team || '—'}</div>
                  <div className="text-slate-500">{app.owner}</div>
                </td>
                <td className="px-5 py-3.5">
                  <div className="flex flex-wrap gap-1.5">
                    {(app.runtimes || []).map((rt) => (
                      <RuntimeBadge key={rt} label={rt} />
                    ))}
                  </div>
                </td>
                <td className="px-5 py-3.5">
                  <div className="flex flex-wrap gap-1.5">
                    {(app.platforms || []).map((pl) => (
                      <PlatformBadge key={pl} platform={pl} />
                    ))}
                  </div>
                </td>
                <td className="px-5 py-3.5">
                  <VulnCountPills counts={app.vuln_counts} />
                </td>
              </tr>
            ))}
            {apps.length === 0 && (
              <tr>
                <td colSpan={5} className="px-5 py-8 text-center text-xs text-slate-500">
                  No applications registered yet. Start karon-agent or run karon-server with --seed-demo.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
