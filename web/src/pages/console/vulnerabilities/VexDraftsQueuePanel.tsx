import { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, Clock, ShieldAlert, ShieldCheck, Sparkles, XCircle } from 'lucide-react';
import { api } from '../../../lib';
import type { VEXDraft, VEXDraftListResponse } from '../../../lib';

const defaultExpiry = () => new Date(Date.now() + 30 * 86400 * 1000).toISOString().slice(0, 10);

function draftStateBadgeCls(state: string): string {
  if (state === 'approved') return 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300';
  if (state === 'rejected') return 'border-rose-500/40 bg-rose-500/15 text-rose-300';
  return 'border-amber-500/40 bg-amber-500/15 text-amber-200';
}

function getDraftState(d: VEXDraft): string {
  return d.approval_state || d.status || 'draft';
}

function getDraftSnapshotCount(d: VEXDraft): number {
  return d.snapshot_count || d.evidence?.snapshot_count || 0;
}

function getDraftWindowDate(primary?: string, fallback?: string): string {
  return (primary || fallback || '').slice(0, 10);
}

function VexDraftEvidenceBadges({
  isLoaded,
  snapCount,
  winStart,
  winEnd,
}: {
  isLoaded: boolean;
  snapCount: number;
  winStart: string;
  winEnd: string;
}) {
  const showWindow = Boolean(winStart || winEnd);
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {isLoaded ? (
        <span className="inline-flex items-center gap-1 rounded border border-rose-500/45 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-rose-300">
          <ShieldAlert className="h-3 w-3" /> Loaded in Memory
        </span>
      ) : (
        <span className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-300">
          <CheckCircle2 className="h-3 w-3" /> Not Loaded
        </span>
      )}
      <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
        {snapCount} snapshot{snapCount === 1 ? '' : 's'}
      </span>
      {showWindow && (
        <span className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
          <Clock className="h-3 w-3 text-cyan-400" />
          {winStart || '?'}..{winEnd || '?'}
        </span>
      )}
    </div>
  );
}

function VexDraftActionButtons({
  visible,
  canApproveDrafts,
  busy,
  onApprove,
  onReject,
}: {
  visible: boolean;
  canApproveDrafts: boolean;
  busy: boolean;
  onApprove: () => void;
  onReject: () => void;
}) {
  if (!visible) return null;
  const disabled = !canApproveDrafts || busy;
  const approveTitle = canApproveDrafts ? undefined : 'Admin or AppSec RBAC role required to approve VEX drafts';
  const rejectTitle = canApproveDrafts ? undefined : 'Admin or AppSec RBAC role required to reject VEX drafts';

  return (
    <div className="flex shrink-0 flex-wrap items-center gap-1.5">
      <button
        onClick={onApprove}
        disabled={disabled}
        title={approveTitle}
        className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-2.5 py-1.5 text-[11px] font-semibold text-white hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-40"
      >
        <CheckCircle2 className="h-3.5 w-3.5" />
        {busy ? 'Activating...' : 'Approve & Activate'}
      </button>
      <button
        onClick={onReject}
        disabled={disabled}
        title={rejectTitle}
        className="inline-flex items-center gap-1 rounded-lg border border-rose-500/45 bg-rose-600/15 px-2.5 py-1.5 text-[11px] font-semibold text-rose-200 hover:bg-rose-600/30 disabled:cursor-not-allowed disabled:opacity-40"
      >
        <XCircle className="h-3.5 w-3.5" /> Reject
      </button>
    </div>
  );
}

function VexDraftRow({
  draft: d,
  canApproveDrafts,
  busy,
  onSelectApp,
  onApprove,
  onReject,
}: {
  draft: VEXDraft;
  canApproveDrafts: boolean;
  busy: boolean;
  onSelectApp: (appId: string) => void;
  onApprove: (draft: VEXDraft) => void;
  onReject: (draft: VEXDraft) => void;
}) {
  const state = getDraftState(d);
  const snapCount = getDraftSnapshotCount(d);
  const winStart = getDraftWindowDate(d.window_start, d.evidence?.window_start);
  const winEnd = getDraftWindowDate(d.window_end, d.evidence?.window_end);
  const reviewSuffix = d.review_note ? ` · "${d.review_note}"` : '';

  return (
    <div className="flex flex-wrap items-start justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/75 p-3 text-xs">
      <div className="space-y-1.5">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono font-bold text-white">{d.cve_id}</span>
          <button onClick={() => onSelectApp(d.app_id)} className="font-semibold text-indigo-300 hover:underline">
            {d.app_name || d.app_id}
          </button>
          {d.package_name && <span className="font-mono text-[11px] text-slate-400">{d.package_name}</span>}
          <span className="rounded border border-indigo-500/35 bg-indigo-500/15 px-1.5 py-0.5 font-mono text-[10px] text-indigo-200">
            Proposed: {d.proposed_vex_status}
          </span>
          <span className={`rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${draftStateBadgeCls(state)}`}>
            {state}
          </span>
        </div>

        <VexDraftEvidenceBadges
          isLoaded={Boolean(d.evidence?.loaded_in_memory)}
          snapCount={snapCount}
          winStart={winStart}
          winEnd={winEnd}
        />

        {d.impact_statement && <p className="text-[11px] text-slate-300">{d.impact_statement}</p>}
        {d.reviewed_by && (
          <p className="font-mono text-[10px] text-slate-500">
            Reviewed by {d.reviewed_by}
            {reviewSuffix}
          </p>
        )}
      </div>

      <VexDraftActionButtons
        visible={state === 'draft'}
        canApproveDrafts={canApproveDrafts}
        busy={busy}
        onApprove={() => onApprove(d)}
        onReject={() => onReject(d)}
      />
    </div>
  );
}

interface Props {
  refreshTrigger: unknown;
  isReadOnlyRole: boolean;
  canApproveDrafts: boolean;
  onSelectApp: (appId: string) => void;
  onApproved: () => Promise<void> | void;
}

export function VexDraftsQueuePanel({
  refreshTrigger,
  isReadOnlyRole,
  canApproveDrafts,
  onSelectApp,
  onApproved,
}: Props) {
  const [draftsData, setDraftsData] = useState<VEXDraftListResponse | null>(null);
  const [draftFilter, setDraftFilter] = useState<'draft' | 'approved' | 'rejected' | 'all'>('draft');
  const [scanningDrafts, setScanningDrafts] = useState(false);
  const [draftNotice, setDraftNotice] = useState('');
  const [draftError, setDraftError] = useState('');
  const [busyDraftId, setBusyDraftId] = useState<number | null>(null);

  const loadDrafts = useCallback(async () => {
    try {
      const res = await api.listVEXDrafts();
      if (res && typeof res === 'object' && Array.isArray(res.drafts)) {
        setDraftsData(res);
      }
    } catch {
      // Gracefully handle servers/mocks without VEX drafts support
    }
  }, []);

  useEffect(() => {
    loadDrafts();
  }, [refreshTrigger, loadDrafts]);

  const handleScanVEXDrafts = async () => {
    if (isReadOnlyRole) return;
    setScanningDrafts(true);
    setDraftError('');
    setDraftNotice('');
    try {
      const res = await api.generateVEXDrafts({});
      const count = res?.generated_count ?? 0;
      setDraftNotice(
        count > 0
          ? `Generated ${count} new OpenVEX draft${count === 1 ? '' : 's'} awaiting human sign-off (min ${res.min_days}d / ${res.min_snapshots} snapshots).`
          : `Scan complete — no additional unloaded CVEs met the observation threshold (${res.min_days}d / ${res.min_snapshots} snapshots).`
      );
      setDraftFilter('draft');
      await loadDrafts();
    } catch (e) {
      setDraftError(String(e));
    } finally {
      setScanningDrafts(false);
    }
  };

  const handleApproveDraft = async (draft: VEXDraft) => {
    if (!canApproveDrafts) return;
    setBusyDraftId(draft.id);
    setDraftError('');
    setDraftNotice('');
    try {
      const payload =
        draft.proposed_vex_status === 'risk_accepted'
          ? {
              status: draft.proposed_vex_status,
              justification: draft.justification,
              impact_statement: draft.impact_statement,
              expires_at: defaultExpiry(),
              review_note: 'Approved via Karon OpenVEX Draft Queue',
            }
          : {
              status: draft.proposed_vex_status,
              justification: draft.justification,
              impact_statement: draft.impact_statement,
              review_note: 'Approved via Karon OpenVEX Draft Queue',
            };
      await api.approveVEXDraft(draft.id, payload);
      setDraftNotice(`Approved & activated OpenVEX statement for ${draft.cve_id} on ${draft.app_name}.`);
      await Promise.all([loadDrafts(), Promise.resolve(onApproved())]);
    } catch (e) {
      setDraftError(String(e));
    } finally {
      setBusyDraftId(null);
    }
  };

  const handleRejectDraft = async (draft: VEXDraft) => {
    if (!canApproveDrafts) return;
    setBusyDraftId(draft.id);
    setDraftError('');
    setDraftNotice('');
    try {
      await api.rejectVEXDraft(draft.id, { review_note: 'Rejected via Karon OpenVEX Draft Queue' });
      setDraftNotice(`Rejected OpenVEX draft for ${draft.cve_id} on ${draft.app_name}.`);
      await loadDrafts();
    } catch (e) {
      setDraftError(String(e));
    } finally {
      setBusyDraftId(null);
    }
  };

  const allDrafts = draftsData?.drafts || [];
  const visibleDrafts = allDrafts.filter((d) =>
    draftFilter === 'all' ? true : (d.approval_state || d.status) === draftFilter
  );
  const pendingCount =
    draftsData?.pending_count ?? allDrafts.filter((d) => (d.approval_state || d.status) === 'draft').length;
  const approvedCount =
    draftsData?.approved_count ?? allDrafts.filter((d) => (d.approval_state || d.status) === 'approved').length;
  const rejectedCount =
    draftsData?.rejected_count ?? allDrafts.filter((d) => (d.approval_state || d.status) === 'rejected').length;

  return (
    <div className="rounded-xl border border-cyan-500/30 bg-slate-900/65 p-4 space-y-3">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-cyan-400" />
            <h3 className="text-sm font-bold text-white">OpenVEX Drafts (Human Approval Queue)</h3>
            <span className="rounded border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-amber-200">
              {pendingCount} Pending
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Drafts never suppress CVEs or policies until explicitly approved by an authorized reviewer.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={handleScanVEXDrafts}
            disabled={isReadOnlyRole || scanningDrafts}
            title={isReadOnlyRole ? 'Read-only role cannot generate VEX drafts' : undefined}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/45 bg-cyan-600/20 px-3 py-1.5 text-xs font-semibold text-cyan-100 transition hover:bg-cyan-600/35 disabled:cursor-not-allowed disabled:opacity-45"
          >
            <Sparkles className="h-3.5 w-3.5" />
            {scanningDrafts ? 'Scanning Unloaded CVEs...' : 'Scan Unloaded CVEs for VEX Drafts'}
          </button>
        </div>
      </div>

      {draftNotice && (
        <div className="rounded-lg border border-emerald-500/35 bg-emerald-950/25 px-3 py-2 text-xs text-emerald-200">
          {draftNotice}
        </div>
      )}
      {draftError && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/30 px-3 py-2 text-xs text-rose-200">
          {draftError}
        </div>
      )}

      {allDrafts.length > 0 && (
        <>
          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                ['draft', `Pending (${pendingCount})`],
                ['approved', `Approved (${approvedCount})`],
                ['rejected', `Rejected (${rejectedCount})`],
                ['all', `All (${allDrafts.length})`],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                onClick={() => setDraftFilter(key)}
                className={`rounded-md px-2.5 py-1 text-[11px] font-semibold transition ${
                  draftFilter === key
                    ? 'bg-cyan-600 text-white'
                    : 'border border-slate-800 bg-slate-950 text-slate-400 hover:text-slate-200'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="space-y-2">
            {visibleDrafts.map((d) => (
              <VexDraftRow
                key={d.id}
                draft={d}
                canApproveDrafts={canApproveDrafts}
                busy={busyDraftId === d.id}
                onSelectApp={onSelectApp}
                onApprove={handleApproveDraft}
                onReject={handleRejectDraft}
              />
            ))}
            {visibleDrafts.length === 0 && (
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-4 text-center text-xs text-slate-500">
                No OpenVEX drafts in this status bucket.
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
