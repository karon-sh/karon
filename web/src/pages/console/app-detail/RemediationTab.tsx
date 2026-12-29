import { Check, Copy, Download, Sparkles } from 'lucide-react';
import type { RemediationBrief } from '../../../lib';
import { KEVBadge, SeverityBadge } from '../../../components/ui';

const PRIORITY_STYLES: Record<string, string> = {
  P0: 'border-rose-500/50 bg-rose-500/20 text-rose-200',
  P1: 'border-amber-500/40 bg-amber-500/15 text-amber-200',
};

function downloadMarkdown(b: RemediationBrief) {
  const blob = new Blob([b.markdown_report], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `karon-remediation-${b.app_name}-${b.environment}.md`;
  a.click();
  URL.revokeObjectURL(url);
}

interface Props {
  brief: RemediationBrief | null;
  loading: boolean;
  error: string;
  copiedKey: string;
  onRetry: () => void;
  onCopy: (key: string, text: string) => void;
}

export function AppRemediationTab({ brief, loading, error, copiedKey, onRetry, onCopy }: Props) {
  return (
    <div className="space-y-4">
      {loading && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-sm text-slate-400">
          Synthesizing modernization &amp; CVE remediation brief from live SBOM + EOL telemetry...
        </div>
      )}
      {error && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
          <span>Failed to generate remediation brief: {error}</span>
          <button
            onClick={onRetry}
            className="rounded-md border border-rose-400/40 bg-rose-500/20 px-2.5 py-1 text-[11px] font-semibold text-rose-100 hover:bg-rose-500/35"
          >
            Retry
          </button>
        </div>
      )}
      {brief && (
        <>
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center gap-2.5">
                  <SeverityBadge severity={brief.risk_rating} />
                  <span className="font-mono text-xs font-semibold text-slate-300">
                    Risk Score: {brief.risk_score}/100
                  </span>
                  <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-300">
                    Engine: {brief.generated_by}
                  </span>
                </div>
                <p className="text-sm leading-relaxed text-slate-200">{brief.executive_summary}</p>
              </div>
              <div className="flex shrink-0 items-center gap-2">
                <button
                  onClick={() => onCopy('md', brief.markdown_report)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-800"
                >
                  {copiedKey === 'md' ? (
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  {copiedKey === 'md' ? 'Copied' : 'Copy Markdown'}
                </button>
                <button
                  onClick={() => downloadMarkdown(brief)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-600/20 px-3 py-1.5 text-xs font-semibold text-indigo-200 transition hover:bg-indigo-600/30"
                >
                  <Download className="h-3.5 w-3.5" /> Download .md
                </button>
              </div>
            </div>

            {brief.ai_narrative ? (
              <div className="mt-4 rounded-lg border border-indigo-500/30 bg-indigo-950/25 p-4">
                <div className="mb-1.5 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-indigo-300">
                  <Sparkles className="h-3.5 w-3.5" /> AI Migration Strategy
                </div>
                <div className="whitespace-pre-line text-xs leading-relaxed text-slate-200">{brief.ai_narrative}</div>
              </div>
            ) : (
              <div className="mt-3 text-[11px] text-slate-500">
                Grounded deterministic playbook (zero external data sent). Set{' '}
                <code className="text-slate-400">KARON_LLM_API_KEY</code> or local Ollama{' '}
                <code className="text-slate-400">KARON_LLM_ENDPOINT</code> on karon-server to enable optional AI
                narrative synthesis.
              </div>
            )}
          </div>

          <div className="space-y-3">
            {(brief.steps || []).map((step, idx) => {
              const pStyle = PRIORITY_STYLES[step.priority] || 'border-sky-500/40 bg-sky-500/15 text-sky-200';
              return (
                <div
                  key={idx}
                  className={`rounded-xl border bg-slate-900/60 p-4 ${
                    step.is_kev ? 'border-rose-500/45' : 'border-slate-800'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`rounded border px-2 py-0.5 font-mono text-[11px] font-bold ${pStyle}`}>
                        {step.priority}
                      </span>
                      {step.is_kev && <KEVBadge />}
                      <h4 className="text-sm font-semibold text-white">{step.title}</h4>
                    </div>
                    <span className="font-mono text-[11px] text-slate-400">{step.target}</span>
                  </div>
                  <p className="mt-2 text-xs text-amber-200/90">{step.impact}</p>
                  <p className="mt-1 text-xs leading-relaxed text-slate-300">{step.action}</p>
                  {step.command && (
                    <div className="mt-3 flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950 px-3 py-2">
                      <code className="break-all font-mono text-[11px] text-emerald-300">{step.command}</code>
                      <button
                        onClick={() => onCopy(`cmd-${idx}`, step.command || '')}
                        className="shrink-0 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[10px] text-slate-300 hover:bg-slate-800"
                      >
                        {copiedKey === `cmd-${idx}` ? 'Copied' : 'Copy'}
                      </button>
                    </div>
                  )}
                </div>
              );
            })}
            {(brief.steps || []).length === 0 && (
              <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/15 p-8 text-center text-sm text-emerald-300">
                No urgent remediation actions required — workload is currently clean and on supported cycles.
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
