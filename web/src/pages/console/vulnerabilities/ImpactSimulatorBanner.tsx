import { Check, Copy, GitPullRequest, Sparkles } from 'lucide-react';
import type { RemediationImpactItem, RemediationImpactResponse } from '../../../lib';

interface Props {
  impact: RemediationImpactResponse;
  copiedCmd: string;
  canOpenFixPR: boolean;
  onCopyCmd: (pkgName: string, cmd: string) => void;
  onSelectApp: (appId: string) => void;
  onPreviewFixPR: (fix: RemediationImpactItem) => void;
  onOpenFixPR: (fix: RemediationImpactItem) => void;
}

export function ImpactSimulatorBanner({
  impact,
  copiedCmd,
  canOpenFixPR,
  onCopyCmd,
  onSelectApp,
  onPreviewFixPR,
  onOpenFixPR,
}: Props) {
  const { summary, top_fixes } = impact;
  return (
    <div className="rounded-xl border border-indigo-500/35 bg-gradient-to-br from-indigo-950/35 via-slate-900/80 to-slate-900/70 p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-indigo-300">
            <Sparkles className="h-4 w-4 text-indigo-400" />
            Top-3 Fixes Blast-Radius Impact Simulator
          </div>
          <p className="mt-1 text-sm font-medium text-white">{summary.headline}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          {summary.total_kevs > 0 && (
            <span className="rounded-md border border-rose-500/40 bg-rose-500/15 px-2.5 py-1 font-semibold text-rose-200">
              -{summary.top_n_kev_pct}% CISA KEVs
            </span>
          )}
          <span className="rounded-md border border-indigo-500/40 bg-indigo-500/15 px-2.5 py-1 font-semibold text-indigo-200">
            -{summary.top_n_cve_pct}% Open CVEs
          </span>
          {summary.top_n_attack_paths_broken > 0 && (
            <span className="rounded-md border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 font-semibold text-emerald-200">
              {summary.top_n_attack_paths_broken} Attack Path{summary.top_n_attack_paths_broken === 1 ? '' : 's'} Broken
            </span>
          )}
        </div>
      </div>

      <div className="mt-3 grid grid-cols-1 gap-2.5 lg:grid-cols-3">
        {top_fixes.map((fix) => (
          <div
            key={`${fix.ecosystem}:${fix.package_name}`}
            className="flex flex-col justify-between rounded-lg border border-slate-800 bg-slate-950/75 p-3 text-xs"
          >
            <div>
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono font-bold text-white">
                  #{fix.rank} {fix.package_name}
                </span>
                <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                  {fix.ecosystem || 'pkg'}
                </span>
              </div>
              <div className="mt-1 font-mono text-[11px] text-slate-400">
                {fix.current_versions.join(', ')} →{' '}
                <span className="font-semibold text-emerald-300">{fix.recommended_version || 'latest'}</span>
              </div>
              <div className="mt-2 flex flex-wrap gap-1">
                {fix.kev_eliminated > 0 && (
                  <span className="rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-rose-300">
                    -{fix.kev_eliminated} KEV
                  </span>
                )}
                <span className="rounded border border-orange-500/35 bg-orange-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-orange-300">
                  -{fix.cves_eliminated} CVE{fix.cves_eliminated === 1 ? '' : 's'}
                </span>
                {fix.confirmed_loaded_eliminated > 0 && (
                  <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-300">
                    IN MEMORY
                  </span>
                )}
                {fix.attack_paths_broken > 0 && (
                  <span className="rounded border border-cyan-500/40 bg-cyan-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-cyan-200">
                    Breaks {fix.attack_paths_broken} path{fix.attack_paths_broken === 1 ? '' : 's'}
                  </span>
                )}
              </div>
              <div className="mt-2 flex flex-wrap gap-1">
                {fix.affected_apps.slice(0, 3).map((a) => (
                  <button
                    key={a.app_id}
                    onClick={() => onSelectApp(a.app_id)}
                    className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-[10px] text-indigo-300 hover:border-indigo-500/50 hover:text-indigo-200"
                  >
                    {a.app_name}
                  </button>
                ))}
                {fix.affected_apps_count > 3 && (
                  <span className="text-[10px] text-slate-500">+{fix.affected_apps_count - 3} more</span>
                )}
              </div>
            </div>
            <div className="mt-2.5 space-y-2">
              <div className="flex items-center justify-between gap-2 rounded border border-slate-800 bg-slate-900/90 px-2 py-1.5 font-mono text-[10px] text-slate-300">
                <span className="truncate">{fix.upgrade_command}</span>
                <button
                  onClick={() => onCopyCmd(fix.package_name, fix.upgrade_command)}
                  className="shrink-0 text-indigo-300 hover:text-indigo-200"
                  title="Copy upgrade command"
                >
                  {copiedCmd === fix.package_name ? (
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                </button>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  onClick={() => onPreviewFixPR(fix)}
                  className="inline-flex flex-1 items-center justify-center gap-1 rounded-md border border-indigo-500/40 bg-indigo-600/20 px-2 py-1.5 text-[11px] font-semibold text-indigo-200 transition hover:bg-indigo-600/35"
                >
                  <GitPullRequest className="h-3 w-3" /> Preview Fix PR
                </button>
                {canOpenFixPR ? (
                  <button
                    onClick={() => onOpenFixPR(fix)}
                    className="inline-flex flex-1 items-center justify-center gap-1 rounded-md bg-emerald-600 px-2 py-1.5 text-[11px] font-semibold text-white transition hover:bg-emerald-500"
                  >
                    <GitPullRequest className="h-3 w-3" /> Open Fix PR
                  </button>
                ) : (
                  <button
                    disabled
                    title="Read-only role cannot open live Fix PRs"
                    className="inline-flex flex-1 cursor-not-allowed items-center justify-center gap-1 rounded-md border border-slate-800 bg-slate-900 px-2 py-1.5 text-[11px] font-semibold text-slate-500 opacity-60"
                  >
                    <GitPullRequest className="h-3 w-3" /> Open Fix PR
                  </button>
                )}
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
