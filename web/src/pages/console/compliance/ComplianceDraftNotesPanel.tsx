import { useState } from 'react';
import { Check, Copy, FileText, Sparkles } from 'lucide-react';
import type { ComplianceDraftNote, ComplianceDraftNotesResponse } from '../../../lib';

function formatDraftNotesMarkdown(dn: ComplianceDraftNotesResponse): string {
  const lines: string[] = [
    `# Compliance Gap Remediation Notes — ${dn.title || dn.framework}`,
    `> ${dn.watermark || 'DRAFT — Generated from verified live Karon telemetry. Human review required before submission.'}`,
    '',
    `- **Score:** ${dn.score_percent}% (${dn.failed_controls} FAIL, ${dn.warn_controls} WARN)`,
    `- **Generated:** ${dn.generated_at}`,
    '',
  ];
  if (dn.llm_enriched && dn.ai_narrative_draft) {
    lines.push('## AI Narrative Draft (BYO-LLM — Human Review Required)', '', dn.ai_narrative_draft, '');
  }
  for (const note of dn.notes || []) {
    lines.push(`### [${note.status}] ${note.control_id} (${note.article}) — ${note.title}`);
    lines.push(`- **Verified Metric:** ${note.verified_metric}`);
    if ((note.affected_apps || []).length > 0) {
      lines.push(`- **Affected Apps:** ${(note.affected_apps || []).join(', ')}`);
    }
    if ((note.recommended_actions || []).length > 0) {
      lines.push('- **Recommended Actions:**');
      for (const act of note.recommended_actions || []) {
        lines.push(`  - ${act}`);
      }
    }
    lines.push('', note.deterministic_note, '');
  }
  return lines.join('\n');
}

function DraftNoteCard({ note }: { note: ComplianceDraftNote }) {
  const isFail = note.status === 'FAIL';
  const affectedApps = note.affected_apps || [];
  const actions = note.recommended_actions || [];

  return (
    <div
      className={`rounded-xl border p-4 text-xs space-y-2 ${
        isFail ? 'border-rose-500/40 bg-rose-950/15' : 'border-amber-500/40 bg-amber-950/15'
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded bg-slate-950/85 px-1.5 py-0.5 font-mono text-[10px] font-bold text-white">
            {note.control_id}
          </span>
          <span className="font-mono text-[11px] text-slate-400">{note.article}</span>
          <span className="font-semibold text-white">{note.title}</span>
        </div>
        <div className="flex items-center gap-2 font-mono">
          <span className="text-[11px] text-slate-300">{note.verified_metric}</span>
          <span
            className={`rounded px-2 py-0.5 text-[10px] font-bold ${
              isFail ? 'bg-rose-500/25 text-rose-200' : 'bg-amber-500/25 text-amber-200'
            }`}
          >
            {note.status}
          </span>
        </div>
      </div>

      {affectedApps.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] text-slate-400">Affected apps:</span>
          {affectedApps.map((appName) => (
            <span
              key={appName}
              className="rounded border border-slate-700 bg-slate-950/80 px-2 py-0.5 font-mono text-[11px] text-slate-200"
            >
              {appName}
            </span>
          ))}
        </div>
      )}

      {actions.length > 0 && (
        <div>
          <div className="text-[11px] font-semibold text-slate-300">Recommended Actions:</div>
          <ul className="mt-1 list-disc space-y-1 pl-5 text-slate-200">
            {actions.map((act, idx) => (
              <li key={idx}>{act}</li>
            ))}
          </ul>
        </div>
      )}

      <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3 font-mono text-[11px] leading-relaxed text-slate-300">
        {note.deterministic_note}
      </div>
    </div>
  );
}

interface Props {
  draftNotes: ComplianceDraftNotesResponse | null;
  error: string;
}

export function ComplianceDraftNotesPanel({ draftNotes, error }: Props) {
  const [copiedNotes, setCopiedNotes] = useState(false);

  const copyAllNotesMarkdown = () => {
    if (!draftNotes) return;
    navigator.clipboard?.writeText(formatDraftNotesMarkdown(draftNotes));
    setCopiedNotes(true);
    setTimeout(() => setCopiedNotes(false), 1800);
  };

  return (
    <>
      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
          Failed to generate compliance gap draft notes: {error}
        </div>
      )}

      {draftNotes && (
        <div className="rounded-2xl border border-amber-500/35 bg-slate-900/75 p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <FileText className="h-4 w-4 text-amber-400" />
                <h3 className="text-sm font-bold text-white">
                  Compliance Gap Remediation Notes ({draftNotes.title || draftNotes.framework})
                </h3>
                <span className="rounded border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-rose-200">
                  {draftNotes.failed_controls} FAIL
                </span>
                <span className="rounded border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-amber-200">
                  {draftNotes.warn_controls} WARN
                </span>
              </div>
              {draftNotes.watermark && (
                <p className="mt-1 font-mono text-[11px] text-amber-200/85">{draftNotes.watermark}</p>
              )}
            </div>
            <button
              onClick={copyAllNotesMarkdown}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-semibold text-slate-200 transition hover:bg-slate-800"
            >
              {copiedNotes ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
              {copiedNotes ? 'Copied Markdown' : 'Copy All Markdown'}
            </button>
          </div>

          {draftNotes.llm_enriched && draftNotes.ai_narrative_draft && (
            <div className="rounded-xl border border-fuchsia-500/40 bg-fuchsia-950/25 p-4 space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-fuchsia-300">
                  <Sparkles className="h-3.5 w-3.5" /> BYO-LLM Auditor Narrative Draft
                </span>
                <span className="rounded border border-fuchsia-400/40 bg-fuchsia-500/20 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-fuchsia-200">
                  {draftNotes.watermark || 'AI DRAFT · HUMAN SIGN-OFF REQUIRED'}
                </span>
              </div>
              <p className="whitespace-pre-line text-xs leading-relaxed text-slate-200">
                {draftNotes.ai_narrative_draft}
              </p>
            </div>
          )}

          {(draftNotes.notes || []).length === 0 ? (
            <div className="rounded-xl border border-emerald-500/35 bg-emerald-950/20 p-4 text-xs text-emerald-200">
              All evaluated controls currently PASS — no WARN or FAIL gap remediation notes required.
            </div>
          ) : (
            <div className="space-y-3">
              {(draftNotes.notes || []).map((note) => (
                <DraftNoteCard key={note.control_id} note={note} />
              ))}
            </div>
          )}
        </div>
      )}
    </>
  );
}
