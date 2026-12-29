import { Building2, ChevronRight } from 'lucide-react';
import type { AppSummary } from '../../../lib';
import { AgeBadge, EnvBadge, PlatformBadge, RuntimeBadge, ShadowBadge, VulnCountPills } from '../../../components/ui';

function cardBorder(app: AppSummary): string {
  if ((app.vuln_counts?.CRITICAL || 0) > 0) return 'border-rose-500/50 bg-rose-950/15 hover:border-rose-400';
  if (app.has_shadow) return 'border-fuchsia-500/50 bg-fuchsia-950/15 hover:border-fuchsia-400';
  if ((app.vuln_counts?.HIGH || 0) > 0 || app.has_eol)
    return 'border-amber-500/40 bg-amber-950/10 hover:border-amber-400';
  return 'border-slate-800 bg-slate-900/70 hover:border-indigo-500/50';
}

function DomainAppCard({ app, onSelectApp }: { app: AppSummary; onSelectApp: (id: string) => void }) {
  return (
    <button
      onClick={() => onSelectApp(app.id)}
      className={`group flex flex-col justify-between rounded-xl border p-4 text-left transition ${cardBorder(app)}`}
    >
      <div>
        <div className="flex items-start justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-sm font-bold text-white group-hover:text-indigo-200">{app.name}</span>
            <EnvBadge env={app.environment} />
          </div>
          <ChevronRight className="h-4 w-4 shrink-0 text-slate-500 transition group-hover:translate-x-0.5 group-hover:text-slate-300" />
        </div>

        <div className="mt-1 text-xs text-slate-400">
          Team: <span className="text-slate-300">{app.team || 'unassigned'}</span>
        </div>

        <div className="mt-3 flex flex-wrap gap-1.5">
          {(app.runtimes || []).map((r) => (
            <RuntimeBadge key={r} label={r} />
          ))}
        </div>

        <div className="mt-2.5 flex flex-wrap gap-1.5">
          {(app.platforms || []).map((pl) => (
            <PlatformBadge key={pl} platform={pl} />
          ))}
          {app.has_eol && (
            <span className="rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-rose-300">
              EOL
            </span>
          )}
          {app.has_shadow && <ShadowBadge />}
          {(app.oldest_artifact_days || 0) >= 365 && <AgeBadge days={app.oldest_artifact_days} />}
        </div>
      </div>

      <div className="mt-4 flex items-center justify-between border-t border-slate-800/70 pt-3">
        <span className="font-mono text-[11px] text-slate-500">
          {app.host_count} host · {app.process_count} proc · {app.component_count} libs
        </span>
        <VulnCountPills counts={app.vuln_counts} />
      </div>
    </button>
  );
}

export function DomainMatrixView({
  domains,
  onSelectApp,
}: {
  domains: [string, AppSummary[]][];
  onSelectApp: (id: string) => void;
}) {
  return (
    <div className="space-y-6">
      {domains.length === 0 && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-10 text-center text-sm text-slate-500">
          No applications in your current scope yet. Connect a host or daemon to populate the org topology map.
        </div>
      )}
      {domains.map(([domain, domainApps]) => (
        <div key={domain} className="rounded-2xl border border-slate-800/90 bg-slate-900/40 p-5">
          <div className="mb-4 flex items-center justify-between border-b border-slate-800/80 pb-3">
            <div className="flex items-center gap-2">
              <Building2 className="h-4 w-4 text-indigo-400" />
              <h3 className="text-sm font-bold tracking-tight text-white">{domain}</h3>
              <span className="rounded-md bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-400">
                {domainApps.length} app{domainApps.length === 1 ? '' : 's'}
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
            {domainApps.map((app) => (
              <DomainAppCard key={app.id} app={app} onSelectApp={onSelectApp} />
            ))}
          </div>
        </div>
      ))}
    </div>
  );
}
