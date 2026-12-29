import { useState } from 'react';
import { Check, Copy, Download, GitPullRequest } from 'lucide-react';
import { api } from '../../../lib';
import type { AIFixKit } from '../../../lib';

type FixMode = 'renovate' | 'claude' | 'copilot';

const FIX_MODES: readonly { id: FixMode; label: string; copyLabel: string }[] = [
  { id: 'renovate', label: 'Mend Renovate (renovate.json)', copyLabel: 'Copy renovate.json' },
  { id: 'claude', label: 'Claude Code Prompt', copyLabel: 'Copy for Claude Code' },
  { id: 'copilot', label: 'GitHub Copilot Prompt', copyLabel: 'Copy for GitHub Copilot' },
];

function getFixContent(kit: AIFixKit, mode: FixMode): string {
  if (mode === 'renovate') return kit.renovate_json;
  if (mode === 'claude') return kit.claude_code_prompt;
  return kit.copilot_prompt;
}

function buildFixSummarySuffix(kit: AIFixKit): string {
  const parts: string[] = [];
  if (kit.vex_skipped_count > 0) parts.push(`${kit.vex_skipped_count} OpenVEX-suppressed CVE(s) automatically excluded`);
  if (kit.high_risk_license_count > 0) parts.push(`${kit.high_risk_license_count} high-risk license guardrail(s)`);
  if (kit.posture_issue_count > 0) parts.push(`${kit.posture_issue_count} runtime hardening fix(es)`);
  return parts.length > 0 ? ` · ${parts.join(' · ')}` : '';
}

interface Props {
  appId: string;
  fixKit: AIFixKit | null;
  loading: boolean;
  error: string;
  copiedKey: string;
  canOpenFixPR: boolean;
  onRetry: () => void;
  onCopy: (key: string, text: string) => void;
  onPreviewFixPR: () => void;
  onOpenFixPR: () => void;
}

export function AppAutoFixTab({
  appId,
  fixKit,
  loading,
  error,
  copiedKey,
  canOpenFixPR,
  onRetry,
  onCopy,
  onPreviewFixPR,
  onOpenFixPR,
}: Props) {
  const [fixMode, setFixMode] = useState<FixMode>('renovate');
  const activeModeMeta = FIX_MODES.find((m) => m.id === fixMode) || FIX_MODES[0];

  return (
    <div className="space-y-4">
      {loading && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-sm text-slate-400">
          Generating production-grounded Mend Renovate config &amp; Claude / Copilot fix prompts...
        </div>
      )}
      {error && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
          <span>Failed to generate Renovate &amp; AI Fix Kit: {error}</span>
          <button
            onClick={onRetry}
            className="rounded-md border border-rose-400/40 bg-rose-500/20 px-2.5 py-1 text-[11px] font-semibold text-rose-100 hover:bg-rose-500/35"
          >
            Retry
          </button>
        </div>
      )}
      {fixKit && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-fuchsia-500/35 bg-gradient-to-r from-fuchsia-950/30 via-slate-900 to-indigo-950/30 p-5">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-sm font-bold text-white">
                  Production-Grounded Mend Renovate &amp; AI Coding Agent Fix Kit
                </h3>
                <span className="rounded border border-emerald-500/35 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
                  Zero Secrets · Zero IPs · OpenVEX Aware
                </span>
              </div>
              <p className="text-xs text-slate-300">
                Synthesized from live production telemetry:{' '}
                <strong className="text-white">{fixKit.action_count}</strong> prioritized fix(es)
                {buildFixSummarySuffix(fixKit)}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={onPreviewFixPR}
                className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/45 bg-indigo-600/25 px-3 py-2 text-xs font-semibold text-indigo-100 transition hover:bg-indigo-600/40"
              >
                <GitPullRequest className="h-3.5 w-3.5" /> Preview Fix PR
              </button>
              {canOpenFixPR ? (
                <button
                  onClick={onOpenFixPR}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500"
                >
                  <GitPullRequest className="h-3.5 w-3.5" /> Open Fix PR
                </button>
              ) : (
                <button
                  disabled
                  title="Read-only role cannot open live Fix PRs"
                  className="inline-flex cursor-not-allowed items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-xs font-semibold text-slate-500 opacity-60"
                >
                  <GitPullRequest className="h-3.5 w-3.5" /> Open Fix PR
                </button>
              )}
              <a
                href={api.getAppRenovateUrl(appId, true)}
                download="renovate.json"
                className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-indigo-500"
              >
                <Download className="h-3.5 w-3.5" /> Download renovate.json
              </a>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap gap-2">
              {FIX_MODES.map((m) => (
                <button
                  key={m.id}
                  onClick={() => setFixMode(m.id)}
                  className={`rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
                    fixMode === m.id
                      ? 'bg-indigo-600 text-white'
                      : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
                  }`}
                >
                  {m.label}
                </button>
              ))}
            </div>
            <button
              onClick={() => onCopy(`fix-${fixMode}`, getFixContent(fixKit, fixMode))}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-semibold text-slate-200 hover:bg-slate-800"
            >
              {copiedKey === `fix-${fixMode}` ? (
                <Check className="h-3.5 w-3.5 text-emerald-400" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
              {copiedKey === `fix-${fixMode}` ? 'Copied!' : activeModeMeta.copyLabel}
            </button>
          </div>

          <pre className="max-h-[460px] overflow-auto whitespace-pre-wrap rounded-xl border border-slate-800 bg-slate-950 p-4 font-mono text-xs leading-relaxed text-emerald-300">
            {getFixContent(fixKit, fixMode)}
          </pre>

          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="mb-1.5 flex items-center justify-between text-xs">
              <span className="font-semibold text-slate-200">
                Local / CI Verification Gate (Run After Renovate / Claude / Copilot Applies Fixes)
              </span>
              <button
                onClick={() => onCopy('verify-script', fixKit.verification_script)}
                className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 text-[11px] text-slate-300 hover:bg-slate-800"
              >
                {copiedKey === 'verify-script' ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre className="overflow-x-auto font-mono text-[11px] text-cyan-300">{fixKit.verification_script}</pre>
          </div>
        </div>
      )}
    </div>
  );
}
