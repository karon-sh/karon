import { useState } from 'react';
import { AlertTriangle, Check, CheckCircle2, Copy, Edit3, ExternalLink, GitPullRequest } from 'lucide-react';
import type { CampaignPRResponse, CampaignTarget, CampaignTargetState } from '../../../lib';
import { EnvBadge } from '../../../components/ui';

const TARGET_STATES: { value: CampaignTargetState; label: string }[] = [
  { value: 'detected', label: 'Detected' },
  { value: 'assigned', label: 'Assigned' },
  { value: 'pr_opened', label: 'PR Opened' },
  { value: 'pr_merged', label: 'PR Merged' },
  { value: 'stale_deploy', label: 'STALE DEPLOY' },
  { value: 'verified_eliminated', label: 'VERIFIED IN PROD' },
];

const SIMPLE_STATE_STYLES: Record<string, { cls: string; label: string }> = {
  pr_merged: { cls: 'border-amber-500/45 bg-amber-500/15 text-amber-200', label: 'PR Merged' },
  pr_opened: { cls: 'border-cyan-500/45 bg-cyan-500/15 text-cyan-200', label: 'PR Opened' },
  assigned: { cls: 'border-indigo-500/40 bg-indigo-500/15 text-indigo-200', label: 'Assigned' },
};

export function TargetStateBadge({ state }: { state?: string }) {
  const s = (state || 'detected').toLowerCase();
  if (s === 'verified_eliminated') {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-emerald-500/50 bg-emerald-500/20 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-emerald-200">
        <CheckCircle2 className="h-3 w-3 text-emerald-300" /> VERIFIED IN PROD
      </span>
    );
  }
  if (s === 'stale_deploy') {
    return (
      <div className="space-y-0.5">
        <span className="inline-flex items-center gap-1 rounded border border-rose-500/60 bg-rose-600/25 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-rose-100">
          <AlertTriangle className="h-3 w-3 text-rose-300" /> STALE DEPLOY
        </span>
        <div className="text-[10px] font-medium text-rose-300">Merged in Git, still running in prod!</div>
      </div>
    );
  }
  const simple = SIMPLE_STATE_STYLES[s] || {
    cls: 'border-slate-700 bg-slate-800/80 text-slate-300',
    label: 'Detected',
  };
  return (
    <span className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${simple.cls}`}>
      {simple.label}
    </span>
  );
}

function PrResultPreview({
  prRes,
  copied,
  onCopy,
}: {
  prRes: CampaignPRResponse;
  copied: boolean;
  onCopy: () => void;
}) {
  return (
    <div className="max-w-md space-y-1.5 rounded-lg border border-cyan-500/35 bg-slate-950 p-3 text-[11px]">
      <div className="flex items-center justify-between gap-2">
        <span className="font-mono text-[10px] font-bold uppercase text-cyan-300">
          {prRes.mode === 'live' ? 'Live PR Created' : 'Dry-Run PR Payload Preview'} ({prRes.provider})
        </span>
        <button onClick={onCopy} className="inline-flex items-center gap-1 text-[10px] text-slate-300 hover:text-white">
          {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
          {copied ? 'Copied' : 'Copy Body'}
        </button>
      </div>
      <div className="font-semibold text-white">{prRes.title}</div>
      <div className="font-mono text-[10px] text-slate-400">Branch: {prRes.branch}</div>
      {prRes.pr_url && (
        <a
          href={prRes.pr_url}
          target="_blank"
          rel="noreferrer"
          className="inline-flex items-center gap-1 font-mono text-emerald-300 hover:underline"
        >
          {prRes.pr_url} <ExternalLink className="h-3 w-3" />
        </a>
      )}
      <p className="text-slate-400">{prRes.note}</p>
    </div>
  );
}

function TargetInlineEditor({
  editState,
  editPRUrl,
  editTicketKey,
  saving,
  onStateChange,
  onPRUrlChange,
  onTicketKeyChange,
  onSave,
}: {
  editState: CampaignTargetState;
  editPRUrl: string;
  editTicketKey: string;
  saving: boolean;
  onStateChange: (v: CampaignTargetState) => void;
  onPRUrlChange: (v: string) => void;
  onTicketKeyChange: (v: string) => void;
  onSave: () => void;
}) {
  return (
    <div className="space-y-2 rounded-lg border border-indigo-500/35 bg-slate-950 p-2.5">
      <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-3">
        <select
          aria-label="Target state"
          value={editState}
          onChange={(e) => onStateChange(e.target.value as CampaignTargetState)}
          className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-white"
        >
          {TARGET_STATES.map((st) => (
            <option key={st.value} value={st.value}>
              {st.label}
            </option>
          ))}
        </select>
        <input
          type="url"
          aria-label="PR URL"
          value={editPRUrl}
          onChange={(e) => onPRUrlChange(e.target.value)}
          placeholder="https://github.com/.../pull/12"
          className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-white placeholder-slate-500"
        />
        <input
          type="text"
          aria-label="Ticket key"
          value={editTicketKey}
          onChange={(e) => onTicketKeyChange(e.target.value)}
          placeholder="SEC-142"
          className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-white placeholder-slate-500"
        />
      </div>
      <button
        onClick={onSave}
        disabled={saving}
        className="rounded bg-indigo-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-indigo-500 disabled:opacity-45"
      >
        {saving ? 'Saving...' : 'Save Target'}
      </button>
    </div>
  );
}

interface RowProps {
  campaignId: string;
  target: CampaignTarget;
  canWrite: boolean;
  prBusy: boolean;
  prRes?: CampaignPRResponse;
  copiedPR: boolean;
  onSelectApp?: (appId: string) => void;
  onOpenPR: (campaignId: string, target: CampaignTarget) => void;
  onCopyPRBody: (key: string, body: string) => void;
  onSaveEdit: (
    campaignId: string,
    targetId: number,
    patch: { state: CampaignTargetState; pr_url: string; ticket_key: string }
  ) => Promise<boolean>;
}

function TargetAppCell({ tgt, onSelectApp }: { tgt: CampaignTarget; onSelectApp?: (appId: string) => void }) {
  return (
    <td className="px-4 py-3">
      <div className="flex flex-wrap items-center gap-1.5">
        {onSelectApp && tgt.app_id ? (
          <button onClick={() => onSelectApp(tgt.app_id)} className="font-semibold text-indigo-300 hover:underline">
            {tgt.app_name}
          </button>
        ) : (
          <span className="font-semibold text-white">{tgt.app_name}</span>
        )}
        <EnvBadge env={tgt.environment} />
      </div>
      <div className="mt-0.5 text-[10px] text-slate-500">
        {tgt.team || 'unassigned'}
        {tgt.owner ? ` · ${tgt.owner}` : ''}
      </div>
      {tgt.notes && <div className="mt-1 max-w-xs text-[11px] text-slate-300">{tgt.notes}</div>}
    </td>
  );
}

function TargetPrTicketCell({ tgt }: { tgt: CampaignTarget }) {
  return (
    <td className="px-4 py-3 font-mono text-[11px]">
      {tgt.pr_url ? (
        <a
          href={tgt.pr_url}
          target="_blank"
          rel="noreferrer"
          className="inline-flex items-center gap-1 text-cyan-300 hover:underline"
        >
          PR {tgt.pr_number ? `#${tgt.pr_number}` : 'Link'}
          <ExternalLink className="h-3 w-3" />
        </a>
      ) : (
        <span className="text-slate-500">No PR linked</span>
      )}
      {tgt.ticket_key && <div className="mt-0.5 text-[10px] text-indigo-300">{tgt.ticket_key}</div>}
    </td>
  );
}

export function CampaignTargetRow({
  campaignId,
  target: tgt,
  canWrite,
  prBusy,
  prRes,
  copiedPR,
  onSelectApp,
  onOpenPR,
  onCopyPRBody,
  onSaveEdit,
}: RowProps) {
  const [editing, setEditing] = useState(false);
  const [editState, setEditState] = useState<CampaignTargetState>(tgt.state || 'detected');
  const [editPRUrl, setEditPRUrl] = useState(tgt.pr_url || '');
  const [editTicketKey, setEditTicketKey] = useState(tgt.ticket_key || '');
  const [saving, setSaving] = useState(false);

  const key = `${campaignId}:${tgt.id}`;

  const toggleEdit = () => {
    if (!editing) {
      setEditState(tgt.state || 'detected');
      setEditPRUrl(tgt.pr_url || '');
      setEditTicketKey(tgt.ticket_key || '');
    }
    setEditing((v) => !v);
  };

  const handleSave = async () => {
    setSaving(true);
    const ok = await onSaveEdit(campaignId, tgt.id, {
      state: editState,
      pr_url: editPRUrl.trim(),
      ticket_key: editTicketKey.trim(),
    });
    setSaving(false);
    if (ok) setEditing(false);
  };

  return (
    <tr className="align-top hover:bg-slate-800/25">
      <TargetAppCell tgt={tgt} onSelectApp={onSelectApp} />

      <td className="px-4 py-3 font-mono text-[11px]">
        <div className="text-slate-200">{tgt.current_version || 'detected'}</div>
        {tgt.target_version && <div className="text-emerald-300">→ {tgt.target_version}</div>}
      </td>

      <td className="px-4 py-3">
        <TargetStateBadge state={tgt.state} />
      </td>

      <TargetPrTicketCell tgt={tgt} />

      <td className="px-4 py-3">
        {!canWrite ? (
          <span className="font-mono text-[10px] uppercase text-slate-500">Read-only</span>
        ) : (
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                onClick={() => onOpenPR(campaignId, tgt)}
                disabled={prBusy}
                className="inline-flex items-center gap-1 rounded border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-1 text-[11px] font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-45"
              >
                <GitPullRequest className="h-3 w-3" />
                {prBusy ? 'Preparing...' : 'Open / Preview PR'}
              </button>
              <button
                onClick={toggleEdit}
                className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-300 transition hover:bg-slate-800"
              >
                <Edit3 className="h-3 w-3" />
                {editing ? 'Cancel' : 'Update'}
              </button>
            </div>

            {editing && (
              <TargetInlineEditor
                editState={editState}
                editPRUrl={editPRUrl}
                editTicketKey={editTicketKey}
                saving={saving}
                onStateChange={setEditState}
                onPRUrlChange={setEditPRUrl}
                onTicketKeyChange={setEditTicketKey}
                onSave={handleSave}
              />
            )}

            {prRes && <PrResultPreview prRes={prRes} copied={copiedPR} onCopy={() => onCopyPRBody(key, prRes.body || '')} />}
          </div>
        )}
      </td>
    </tr>
  );
}
