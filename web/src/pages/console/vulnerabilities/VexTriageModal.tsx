import { Trash2, X } from 'lucide-react';

export const VEX_JUSTIFICATIONS = [
  'vulnerable_code_not_in_execute_path',
  'inline_mitigations_already_exist',
  'component_not_present',
  'vulnerable_code_cannot_be_controlled_by_adversary',
];

export interface VexTarget {
  cveId: string;
  appId: string;
  appName: string;
  existingId?: number;
}

export function VEXBadge({ status, expiresAt }: { status?: string; expiresAt?: string }) {
  if (!status) return null;
  const map: Record<string, { label: string; cls: string }> = {
    not_affected: {
      label: 'VEX: NOT AFFECTED',
      cls: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
    },
    risk_accepted: {
      label: `VEX: RISK ACCEPTED${expiresAt ? ` (until ${expiresAt.slice(0, 10)})` : ''}`,
      cls: 'border-cyan-500/40 bg-cyan-500/15 text-cyan-200',
    },
    in_triage: {
      label: 'VEX: IN TRIAGE',
      cls: 'border-amber-500/40 bg-amber-500/15 text-amber-200',
    },
    fixed_pending_deploy: {
      label: 'VEX: FIX PENDING DEPLOY',
      cls: 'border-indigo-500/40 bg-indigo-500/15 text-indigo-200',
    },
  };
  const info = map[status] || { label: `VEX: ${status}`, cls: 'border-slate-700 bg-slate-800 text-slate-300' };
  return (
    <span className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${info.cls}`}>
      {info.label}
    </span>
  );
}

interface ModalProps {
  target: VexTarget;
  status: string;
  justification: string;
  impact: string;
  expires: string;
  error: string;
  saving: boolean;
  revokingId: number | null;
  onStatusChange: (v: string) => void;
  onJustificationChange: (v: string) => void;
  onImpactChange: (v: string) => void;
  onExpiresChange: (v: string) => void;
  onRevoke: (id: number) => void;
  onSave: () => void;
  onClose: () => void;
}

export function VexTriageModal({
  target,
  status,
  justification,
  impact,
  expires,
  error,
  saving,
  revokingId,
  onStatusChange,
  onJustificationChange,
  onImpactChange,
  onExpiresChange,
  onRevoke,
  onSave,
  onClose,
}: ModalProps) {
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 px-4 backdrop-blur-sm"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Record OpenVEX Triage Decision"
    >
      <div
        className="w-full max-w-lg rounded-2xl border border-slate-700 bg-slate-900 p-6 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-2">
          <div>
            <h3 className="text-base font-bold text-white">OpenVEX Triage &amp; Risk Acceptance</h3>
            <p className="mt-0.5 font-mono text-xs text-indigo-300">
              {target.cveId} · {target.appName}
            </p>
          </div>
          <button
            onClick={onClose}
            aria-label="Close VEX modal"
            className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-4 space-y-3 text-xs">
          <div>
            <label className="block font-semibold text-slate-300">VEX Status</label>
            <select
              value={status}
              onChange={(e) => onStatusChange(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
            >
              <option value="risk_accepted">risk_accepted (requires expiry date)</option>
              <option value="not_affected">not_affected (code path unreachable / mitigated)</option>
              <option value="in_triage">in_triage (under investigation)</option>
              <option value="fixed_pending_deploy">fixed_pending_deploy</option>
            </select>
          </div>

          <div>
            <label className="block font-semibold text-slate-300">OpenVEX Justification</label>
            <select
              value={justification}
              onChange={(e) => onJustificationChange(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
            >
              {VEX_JUSTIFICATIONS.map((j) => (
                <option key={j} value={j}>
                  {j}
                </option>
              ))}
            </select>
          </div>

          {status === 'risk_accepted' && (
            <div>
              <label className="block font-semibold text-slate-300">
                Mandatory Expiry Date (auto-reopens after date)
              </label>
              <input
                type="date"
                value={expires}
                onChange={(e) => onExpiresChange(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
              />
            </div>
          )}

          <div>
            <label className="block font-semibold text-slate-300">Impact / Mitigation Statement</label>
            <textarea
              rows={3}
              value={impact}
              onChange={(e) => onImpactChange(e.target.value)}
              placeholder="e.g. WAF blocks JNDI payloads; upgrade scheduled in Sprint 42..."
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 placeholder-slate-500"
            />
          </div>

          {error && <div className="rounded-lg border border-rose-500/40 bg-rose-950/30 p-2.5 text-rose-200">{error}</div>}
        </div>

        <div className="mt-5 flex items-center justify-between gap-2">
          <div>
            {target.existingId !== undefined && (
              <button
                onClick={() => onRevoke(target.existingId!)}
                disabled={revokingId === target.existingId || saving}
                className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/45 bg-rose-600/15 px-3 py-2 text-xs font-semibold text-rose-200 hover:bg-rose-600/30 disabled:opacity-50"
              >
                <Trash2 className="h-3.5 w-3.5" />
                {revokingId === target.existingId ? 'Revoking...' : 'Revoke VEX'}
              </button>
            )}
          </div>
          <div className="flex justify-end gap-2">
            <button
              onClick={onClose}
              className="rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
            >
              Cancel
            </button>
            <button
              onClick={onSave}
              disabled={saving}
              className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
            >
              {saving ? 'Saving...' : 'Save VEX Decision'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
