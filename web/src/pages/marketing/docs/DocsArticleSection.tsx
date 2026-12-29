import { useState } from 'react';
import { AlertTriangle, Check, Copy, Info, ShieldCheck, Terminal } from 'lucide-react';
import type { DocGuide } from '../../../data/docsGuides';

type DocSection = DocGuide['sections'][number];

function CodeCard({ label, language, code }: { label: string; language: string; code: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = () => {
    navigator.clipboard?.writeText(code);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-950/90 shadow-lg shadow-black/20">
      <div className="flex items-center justify-between gap-3 border-b border-slate-800/90 bg-slate-900/70 px-4 py-2 text-xs">
        <span className="inline-flex items-center gap-2 font-mono text-slate-300">
          <Terminal className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
          <span className="truncate">{label}</span>
        </span>
        <div className="flex shrink-0 items-center gap-2">
          <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-400">
            {language}
          </span>
          <button
            onClick={handleCopy}
            className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] font-medium text-slate-200 transition hover:bg-slate-800"
          >
            {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
            {copied ? 'Copied' : 'Copy'}
          </button>
        </div>
      </div>
      <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed text-emerald-300/95">{code}</pre>
    </div>
  );
}

const CALLOUT_TONES: Record<string, string> = {
  security: 'border-emerald-500/35 bg-emerald-950/20 text-emerald-100',
  warning: 'border-amber-500/40 bg-amber-950/20 text-amber-100',
  info: 'border-sky-500/35 bg-sky-950/20 text-sky-100',
};

function CalloutIcon({ tone }: { tone: string }) {
  if (tone === 'security') return <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />;
  if (tone === 'warning') return <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />;
  return <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />;
}

export function DocsGuideTable({ table }: { table: NonNullable<DocGuide['table']> }) {
  return (
    <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/50">
      <div className="border-b border-slate-800 px-5 py-3 text-xs font-semibold uppercase tracking-wider text-slate-300">
        {table.title}
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 bg-slate-950/50 text-slate-400">
            <tr>
              {table.headers.map((h) => (
                <th key={h} className="px-4 py-2.5 font-semibold">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {table.rows.map((row, idx) => (
              <tr key={idx} className="hover:bg-slate-800/30">
                {row.map((cell, ci) => (
                  <td
                    key={ci}
                    className={`px-4 py-3 align-top ${
                      ci === 0 ? 'font-mono font-semibold text-indigo-200' : 'text-slate-300'
                    }`}
                  >
                    {cell}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function DocsArticleSection({ sec }: { sec: DocSection }) {
  return (
    <section id={sec.id} className="scroll-mt-24 space-y-4">
      <div>
        <h2 className="text-lg font-bold text-white">{sec.title}</h2>
        <p className="mt-1.5 text-sm leading-relaxed text-slate-300">{sec.summary}</p>
      </div>

      {sec.callout && (
        <div
          className={`flex items-start gap-3 rounded-xl border p-4 text-xs leading-relaxed ${
            CALLOUT_TONES[sec.callout.tone] || CALLOUT_TONES.info
          }`}
        >
          <CalloutIcon tone={sec.callout.tone} />
          <div>
            <div className="font-semibold text-white">{sec.callout.title}</div>
            <p className="mt-1 opacity-90">{sec.callout.body}</p>
          </div>
        </div>
      )}

      {sec.bullets && (
        <ul className="list-disc space-y-1.5 pl-4 text-sm text-slate-300">
          {sec.bullets.map((b) => (
            <li key={b}>{b}</li>
          ))}
        </ul>
      )}

      {sec.codeBlocks && (
        <div className="space-y-3">
          {sec.codeBlocks.map((cb) => (
            <CodeCard key={cb.label} label={cb.label} language={cb.language} code={cb.code} />
          ))}
        </div>
      )}
    </section>
  );
}
