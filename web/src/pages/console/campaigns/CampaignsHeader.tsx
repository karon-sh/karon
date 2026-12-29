import { Flame, Plus, ShieldCheck, Target } from 'lucide-react';
import type { RemediationCampaign } from '../../../lib';

interface Props {
  campaigns: RemediationCampaign[];
  canWrite: boolean;
  onToggleDrawer: () => void;
}

export function CampaignsHeaderAndKpis({ campaigns, canWrite, onToggleDrawer }: Props) {
  const activeCampaigns = campaigns.filter((c) => c.status === 'active').length;
  const totalStaleDeploys = campaigns.reduce((sum, c) => sum + (c.stale_deploy_count || 0), 0);
  const totalVerified = campaigns.reduce((sum, c) => sum + (c.verified_count || 0), 0);
  const totalTargets = campaigns.reduce((sum, c) => sum + (c.total_targets || (c.targets || []).length), 0);

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-indigo-500/30 bg-indigo-950/20 p-5">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <Target className="h-5 w-5 text-indigo-400" />
            <h2 className="text-base font-bold text-white">Closed-Loop Remediation Campaigns War Room</h2>
            {!canWrite && (
              <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[10px] uppercase text-slate-400">
                Read-Only Auditor
              </span>
            )}
          </div>
          <p className="text-xs text-slate-300">
            Track CVE, EOL runtime, weak-crypto, and AI posture fixes from detection through Git PR merge to passive
            live production verification — catching stale deploys automatically.
          </p>
        </div>

        <button
          onClick={onToggleDrawer}
          disabled={!canWrite}
          title={!canWrite ? 'Read-only role cannot launch remediation campaigns' : undefined}
          className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-4 py-2.5 text-xs font-semibold text-white shadow-lg shadow-indigo-950/40 transition hover:bg-indigo-500 disabled:cursor-not-allowed disabled:opacity-45"
        >
          <Plus className="h-4 w-4" />
          Launch Campaign
        </button>
      </div>

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="text-[11px] font-medium text-slate-400">Active Campaigns</div>
          <div className="mt-1 font-mono text-2xl font-bold text-white">{activeCampaigns}</div>
          <div className="mt-0.5 text-[10px] text-slate-500">{campaigns.length} total tracked</div>
        </div>
        <div
          className={`rounded-xl border p-4 ${
            totalStaleDeploys > 0 ? 'border-rose-500/50 bg-rose-950/25' : 'border-slate-800 bg-slate-900/60'
          }`}
        >
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-rose-300">
            <Flame className="h-3.5 w-3.5" /> Stale Deploys (Merged, Still in Prod!)
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-rose-200">{totalStaleDeploys}</div>
          <div className="mt-0.5 text-[10px] text-rose-300/75">PR merged, old artifact still live</div>
        </div>
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/15 p-4">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-emerald-300">
            <ShieldCheck className="h-3.5 w-3.5" /> Verified Eliminated in Prod
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-emerald-200">{totalVerified}</div>
          <div className="mt-0.5 text-[10px] text-emerald-300/75">Confirmed gone by live agents</div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="text-[11px] font-medium text-slate-400">Total Tracked Targets</div>
          <div className="mt-1 font-mono text-2xl font-bold text-white">{totalTargets}</div>
          <div className="mt-0.5 text-[10px] text-slate-500">Scoped to active RBAC view</div>
        </div>
      </div>
    </>
  );
}
