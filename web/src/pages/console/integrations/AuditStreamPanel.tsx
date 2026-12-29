import { Check, Copy, Download, ShieldCheck } from 'lucide-react';
import { api } from '../../../lib';
import type { AuditLogResponse } from '../../../lib';

const SIEM_CURL_SNIPPET = `# Stream hash-chained JSONL audit events into Splunk / Datadog / Elastic:
curl -fsS -H "Authorization: Bearer $KARON_READ_API_KEY" \\
  "$KARON_SERVER_URL/api/v1/audit?format=jsonl&limit=200"`;

function resolveAuditBadge(canReadAudit: boolean, auditLog: AuditLogResponse | null) {
  if (!canReadAudit) {
    return {
      cls: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
      label: 'RBAC Restricted (Admin / Auditor Only)',
    };
  }
  if (auditLog?.chain_verified === true) {
    return {
      cls: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
      label: 'SHA-256 Chain Verified',
    };
  }
  if (auditLog?.chain_verified === false) {
    return {
      cls: 'border-rose-500/50 bg-rose-500/20 font-bold text-rose-200',
      label: 'TAMPER ALERT · Chain Broken',
    };
  }
  return {
    cls: 'border-slate-600/50 bg-slate-800/70 text-slate-300',
    label: 'Audit Unavailable',
  };
}

export function AuditStreamPanel({
  canReadAudit,
  auditLog,
  copiedKey,
  onCopy,
}: {
  canReadAudit: boolean;
  auditLog: AuditLogResponse | null;
  copiedKey: string;
  onCopy: (key: string, text: string) => void;
}) {
  const badge = resolveAuditBadge(canReadAudit, auditLog);
  const events = auditLog?.events || [];

  return (
    <div className="space-y-4 rounded-xl border border-emerald-500/30 bg-slate-900/60 p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-sm font-bold text-white">
                Tamper-Evident SIEM Audit Stream (JSONL) &amp; mTLS Agent Auth
              </h3>
              <span className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${badge.cls}`}>
                {badge.label}
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Every snapshot ingest (including verified <code className="text-slate-300">mTLS CN</code>), VEX triage
              change, MCP tool call, CI policy evaluation, and RBAC denial is hash-chained into an append-only JSONL
              stream (<code className="text-slate-300">--audit-log=/var/log/karon/audit.jsonl</code> or{' '}
              <code className="text-slate-300">GET /api/v1/audit?format=jsonl</code>) ready for Splunk, Datadog,
              Microsoft Sentinel, or Elastic.
            </p>
          </div>
        </div>

        {canReadAudit && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => onCopy('siem-curl', SIEM_CURL_SNIPPET)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              {copiedKey === 'siem-curl' ? (
                <Check className="h-3.5 w-3.5 text-emerald-400" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
              {copiedKey === 'siem-curl' ? 'Copied' : 'Copy SIEM Curl'}
            </button>
            <a
              href={api.getAuditJsonlUrl(true)}
              download="karon-audit.jsonl"
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500"
            >
              <Download className="h-3.5 w-3.5" /> Download JSONL
            </a>
          </div>
        )}
      </div>

      {!canReadAudit ? (
        <div className="rounded-lg border border-amber-500/35 bg-amber-950/20 p-3.5 text-xs text-amber-200">
          Access restricted: SIEM audit logs (<code className="text-amber-100">GET /api/v1/audit</code>) are only
          visible to <strong>Admin</strong> and <strong>Security Auditor</strong> RBAC roles (enforced server-side with
          HTTP 403).
        </div>
      ) : events.length > 0 ? (
        <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950/90">
          <table className="w-full text-left font-mono text-[11px]">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="px-3 py-2">#</th>
                <th className="px-3 py-2">Action</th>
                <th className="px-3 py-2">Actor</th>
                <th className="px-3 py-2">Target</th>
                <th className="px-3 py-2">Status</th>
                <th className="px-3 py-2">SHA-256 Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-slate-300">
              {events.slice(0, 8).map((ev) => (
                <tr key={ev.seq}>
                  <td className="px-3 py-2 text-slate-500">{ev.seq}</td>
                  <td className="px-3 py-2 text-cyan-300">{ev.action}</td>
                  <td className="px-3 py-2">{ev.actor}</td>
                  <td className="px-3 py-2 text-slate-400">{ev.target || '-'}</td>
                  <td className="px-3 py-2">
                    <span
                      className={`rounded px-1.5 py-0.5 text-[10px] uppercase ${
                        ev.status === 'ok' ? 'bg-emerald-500/15 text-emerald-300' : 'bg-rose-500/15 text-rose-300'
                      }`}
                    >
                      {ev.status}
                    </span>
                  </td>
                  <td className="px-3 py-2 text-slate-500">{(ev.entry_hash || '').slice(0, 14)}…</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3 text-xs text-slate-400">
          Click <strong>Test Live tools/list</strong>, <strong>Test / Send Digest</strong>, or save a VEX decision to
          see live SHA-256 hash-chained SIEM events appear here immediately.
        </div>
      )}
    </div>
  );
}
