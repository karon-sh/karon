import { ChevronDown, ChevronRight, Flame, RefreshCw, Trash2 } from 'lucide-react';
import type { CampaignPRResponse, CampaignTarget, CampaignTargetState, RemediationCampaign } from '../../../lib';
import { CampaignTargetRow } from './CampaignTargetRow';

const TARGET_TYPE_LABELS: Record<string, string> = {
  cve: 'CVE / KEV',
  package: 'Package / SBOM',
  eol_runtime: 'EOL Runtime',
  tls_crypto: 'TLS / Weak Crypto',
  ai_posture: 'AI / MCP Posture',
};

const STATUS_TONES: Record<string, string> = {
  completed: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200',
  archived: 'border-slate-700 bg-slate-800 text-slate-400',
};

interface Props {
  campaign: RemediationCampaign;
  isOpen: boolean;
  canWrite: boolean;
  canAdmin: boolean;
  verifying: boolean;
  verifyFeedback?: string;
  prBusyKey: string | null;
  prResults: Record<string, CampaignPRResponse>;
  copiedPRKey: string;
  onToggle: () => void;
  onVerify: (campaignId: string) => void;
  onDelete: (campaignId: string) => void;
  onSelectApp?: (appId: string) => void;
  onOpenPR: (campaignId: string, target: CampaignTarget) => void;
  onCopyPRBody: (key: string, body: string) => void;
  onSaveEdit: (
    campaignId: string,
    targetId: number,
    patch: { state: CampaignTargetState; pr_url: string; ticket_key: string }
  ) => Promise<boolean>;
}

function CampaignCardHeader({
  camp,
  targetsCount,
  isOpen,
  canWrite,
  canAdmin,
  verifying,
  onToggle,
  onVerify,
  onDelete,
}: {
  camp: RemediationCampaign;
  targetsCount: number;
  isOpen: boolean;
  canWrite: boolean;
  canAdmin: boolean;
  verifying: boolean;
  onToggle: () => void;
  onVerify: (campaignId: string) => void;
  onDelete: (campaignId: string) => void;
}) {
  const pct = Math.max(0, Math.min(100, camp.progress_percent || 0));
  const staleCount = camp.stale_deploy_count || 0;
  const statusTone = STATUS_TONES[camp.status] || 'border-indigo-500/40 bg-indigo-500/15 text-indigo-200';
  const progressBarTone = pct === 100 ? 'bg-emerald-500' : staleCount > 0 ? 'bg-rose-500' : 'bg-indigo-500';

  return (
    <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-4">
      <button type="button" onClick={onToggle} className="flex min-w-0 flex-1 items-start gap-3 text-left">
        {isOpen ? (
          <ChevronDown className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
        ) : (
          <ChevronRight className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
        )}
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm font-bold text-white">{camp.title}</span>
            <span className={`rounded border px-2 py-0.5 font-mono text-[10px] font-bold uppercase ${statusTone}`}>
              {camp.status}
            </span>
            <span className="rounded border border-cyan-500/35 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] text-cyan-200">
              {TARGET_TYPE_LABELS[camp.target_type] || camp.target_type}: {camp.target_query}
            </span>
            {camp.fixed_version && (
              <span className="font-mono text-[11px] text-emerald-300">→ {camp.fixed_version}</span>
            )}
            {staleCount > 0 && (
              <span className="inline-flex items-center gap-1 rounded border border-rose-500/50 bg-rose-600/25 px-2 py-0.5 font-mono text-[10px] font-bold text-rose-100">
                <Flame className="h-3 w-3" /> {staleCount} STALE DEPLOY
              </span>
            )}
          </div>
          {camp.description && <p className="text-xs text-slate-400">{camp.description}</p>}
          <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-slate-400">
            <span>
              Verified:{' '}
              <strong className="text-emerald-300">
                {camp.verified_count || 0}/{camp.total_targets || targetsCount}
              </strong>{' '}
              ({pct}%)
            </span>
            {camp.due_date && <span>Due: {camp.due_date}</span>}
            <span>Owner: {camp.created_by || 'admin'}</span>
          </div>
          <div className="mt-1.5 h-1.5 w-full max-w-md overflow-hidden rounded-full bg-slate-800">
            <div className={`h-full rounded-full transition-all ${progressBarTone}`} style={{ width: `${pct}%` }} />
          </div>
        </div>
      </button>

      <div className="flex shrink-0 items-center gap-2">
        <button
          onClick={() => onVerify(camp.id)}
          disabled={!canWrite || verifying}
          title={!canWrite ? 'Read-only role cannot trigger verification' : undefined}
          className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-600/20 px-3 py-1.5 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-600/30 disabled:cursor-not-allowed disabled:opacity-45"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${verifying ? 'animate-spin' : ''}`} />
          {verifying ? 'Verifying...' : 'Verify in Prod'}
        </button>
        {canAdmin && (
          <button
            onClick={() => onDelete(camp.id)}
            title="Delete campaign"
            aria-label={`Delete campaign ${camp.title}`}
            className="rounded-lg border border-slate-800 bg-slate-950 p-1.5 text-slate-400 transition hover:border-rose-500/40 hover:text-rose-300"
          >
            <Trash2 className="h-3.5 w-3.5" />
          </button>
        )}
      </div>
    </div>
  );
}

export function CampaignCard({
  campaign: camp,
  isOpen,
  canWrite,
  canAdmin,
  verifying,
  verifyFeedback,
  prBusyKey,
  prResults,
  copiedPRKey,
  onToggle,
  onVerify,
  onDelete,
  onSelectApp,
  onOpenPR,
  onCopyPRBody,
  onSaveEdit,
}: Props) {
  const targets = camp.targets || [];
  const staleCount = camp.stale_deploy_count || 0;

  return (
    <div
      className={`overflow-hidden rounded-xl border bg-slate-900/60 ${
        staleCount > 0 ? 'border-rose-500/45' : 'border-slate-800'
      }`}
    >
      <CampaignCardHeader
        camp={camp}
        targetsCount={targets.length}
        isOpen={isOpen}
        canWrite={canWrite}
        canAdmin={canAdmin}
        verifying={verifying}
        onToggle={onToggle}
        onVerify={onVerify}
        onDelete={onDelete}
      />

      {verifyFeedback && (
        <div className="border-t border-emerald-500/25 bg-emerald-950/20 px-5 py-2 text-xs text-emerald-200">
          {verifyFeedback}
        </div>
      )}

      {isOpen && (
        <div className="border-t border-slate-800/80 bg-slate-950/45">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 uppercase text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Application &amp; Team</th>
                  <th className="px-4 py-2.5">Observed → Target</th>
                  <th className="px-4 py-2.5">Lifecycle State</th>
                  <th className="px-4 py-2.5">PR / Ticket</th>
                  <th className="px-4 py-2.5">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {targets.map((tgt) => {
                  const key = `${camp.id}:${tgt.id}`;
                  return (
                    <CampaignTargetRow
                      key={tgt.id}
                      campaignId={camp.id}
                      target={tgt}
                      canWrite={canWrite}
                      prBusy={prBusyKey === key}
                      prRes={prResults[key]}
                      copiedPR={copiedPRKey === key}
                      onSelectApp={onSelectApp}
                      onOpenPR={onOpenPR}
                      onCopyPRBody={onCopyPRBody}
                      onSaveEdit={onSaveEdit}
                    />
                  );
                })}
                {targets.length === 0 && (
                  <tr>
                    <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                      Zero live production workloads currently matched this campaign target.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
