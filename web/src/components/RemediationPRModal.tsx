import { useState } from 'react';
import {
  Bot,
  Check,
  Copy,
  ExternalLink,
  GitBranch,
  GitPullRequest,
  ShieldCheck,
  Sparkles,
  Terminal,
  X,
} from 'lucide-react';
import type { BotStatusResponse, RemediationPRResponse } from '../types';

interface Props {
  open: boolean;
  loading: boolean;
  error: string;
  result: RemediationPRResponse | null;
  botStatus: BotStatusResponse | null;
  canWrite: boolean;
  onClose: () => void;
  onOpenLivePR?: () => void;
}

export function RemediationPRModal({
  open,
  loading,
  error,
  result,
  botStatus,
  canWrite,
  onClose,
  onOpenLivePR,
}: Props) {
  const [copiedKey, setCopiedKey] = useState('');

  if (!open) return null;

  const copy = (key: string, value: string) => {
    navigator.clipboard?.writeText(value);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(''), 1800);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 px-4 py-6 backdrop-blur-sm"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Remediation Fix PR Preview"
    >
      <div
        className="flex max-h-[90vh] w-full max-w-3xl flex-col overflow-hidden rounded-2xl border border-slate-700 bg-slate-900 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-slate-800 px-6 py-4">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <GitPullRequest className="h-4 w-4 text-indigo-400" />
              <h3 className="text-base font-bold text-white">Guardrailed Remediation PR Bot</h3>
              {result?.mode && (
                <span
                  className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                    result.mode === 'live'
                      ? 'border-emerald-500/45 bg-emerald-500/15 text-emerald-200'
                      : 'border-indigo-500/45 bg-indigo-500/15 text-indigo-200'
                  }`}
                >
                  {result.mode === 'live' ? 'Live PR Created' : `Mode: ${result.mode}`}
                </span>
              )}
              {result?.human_merge_required && (
                <span className="inline-flex items-center gap-1 rounded border border-amber-500/45 bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-amber-200">
                  <ShieldCheck className="h-3 w-3" /> Human Merge Required
                </span>
              )}
            </div>
            {result && (
              <p className="mt-1 font-mono text-xs text-slate-400">
                {result.app_name || result.app_id} · {result.package_name} {result.current_version || '?'} →{' '}
                <span className="text-emerald-300">{result.target_version || 'latest'}</span>
                {result.cve_id ? ` · ${result.cve_id}` : ''}
              </p>
            )}
          </div>
          <button
            onClick={onClose}
            aria-label="Close Remediation PR modal"
            className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 space-y-4 overflow-y-auto px-6 py-4 text-xs">
          {/* Optional BYO-LLM Active Banner */}
          {botStatus?.llm_enabled && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-fuchsia-500/40 bg-fuchsia-950/30 px-3.5 py-2.5 text-fuchsia-100">
              <div className="flex items-center gap-2">
                <Sparkles className="h-4 w-4 shrink-0 text-fuchsia-300" />
                <span>
                  <strong>BYO-LLM Enrichment Active</strong>
                  {botStatus.llm_model ? ` (${botStatus.llm_model})` : ''} — sanitized narrative notes only; deterministic
                  manifest diff &amp; human merge guardrails remain enforced.
                </span>
              </div>
              {result?.llm_enriched && (
                <span className="rounded border border-fuchsia-400/40 bg-fuchsia-500/20 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-fuchsia-200">
                  LLM Enriched
                </span>
              )}
            </div>
          )}

          {loading && (
            <div className="flex items-center justify-center gap-2 py-12 text-sm text-slate-300">
              <Bot className="h-4 w-4 animate-pulse text-indigo-400" />
              <span>Synthesizing deterministic patch diff &amp; PR guardrails...</span>
            </div>
          )}

          {error && (
            <div className="rounded-xl border border-rose-500/45 bg-rose-950/35 p-4 text-rose-200">
              <strong className="font-semibold">Remediation PR Bot Error:</strong> {error}
            </div>
          )}

          {!loading && result && (
            <>
              {/* Live PR Banner */}
              {result.pr_url && (
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-emerald-500/45 bg-emerald-950/25 px-4 py-3">
                  <div>
                    <div className="font-semibold text-emerald-200">
                      {result.updated_existing_pr
                        ? `Updated Existing Pull Request #${result.pr_number || ''}`
                        : `Opened Pull Request #${result.pr_number || ''}`}{' '}
                      ({result.provider || 'git'})
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-emerald-300/90 break-all">{result.pr_url}</div>
                  </div>
                  <a
                    href={result.pr_url}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500"
                  >
                    <ExternalLink className="h-3.5 w-3.5" /> View Pull Request
                  </a>
                </div>
              )}

              {/* Metadata & Impact Badges */}
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
                  <div className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                    <GitBranch className="h-3.5 w-3.5 text-cyan-400" /> Branch &amp; Manifest
                  </div>
                  <div className="mt-1 font-mono text-xs font-semibold text-cyan-200 break-all">{result.branch}</div>
                  <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                    File: <span className="text-slate-200">{result.manifest_path || 'auto-detected'}</span>
                    {result.repo_slug ? ` · Repo: ${result.repo_slug}` : ''}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                    Runtime-Truth Impact
                  </div>
                  <div className="mt-1.5 flex flex-wrap gap-1.5">
                    {result.confirmed_loaded && (
                      <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-300">
                        CONFIRMED LOADED
                      </span>
                    )}
                    {result.kev_eliminated > 0 && (
                      <span className="rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-rose-300">
                        -{result.kev_eliminated} KEV
                      </span>
                    )}
                    <span className="rounded border border-orange-500/35 bg-orange-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-orange-300">
                      -{result.cves_eliminated} CVE{result.cves_eliminated === 1 ? '' : 's'}
                    </span>
                    {result.attack_paths_broken > 0 && (
                      <span className="rounded border border-cyan-500/40 bg-cyan-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-cyan-200">
                        Breaks {result.attack_paths_broken} path{result.attack_paths_broken === 1 ? '' : 's'}
                      </span>
                    )}
                  </div>
                </div>
              </div>

              {/* PR Title */}
              {result.title && (
                <div className="rounded-lg border border-slate-800 bg-slate-950/70 px-3.5 py-2.5">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">PR Title</div>
                  <div className="mt-0.5 font-semibold text-white">{result.title}</div>
                </div>
              )}

              {/* Unified Diff Preview */}
              <div>
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Unified Diff Preview
                  </span>
                  {result.unified_diff && (
                    <button
                      onClick={() => copy('diff', result.unified_diff)}
                      className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-950 px-2 py-0.5 text-[11px] text-slate-300 hover:bg-slate-800"
                    >
                      {copiedKey === 'diff' ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                      {copiedKey === 'diff' ? 'Copied Diff' : 'Copy Diff'}
                    </button>
                  )}
                </div>
                <pre className="max-h-60 overflow-auto rounded-xl border border-slate-800 bg-slate-950 p-3.5 font-mono text-[11px] leading-relaxed text-slate-200">
                  {result.unified_diff || '# No inline manifest diff generated (see verification command below).'}
                </pre>
              </div>

              {/* Verification Command */}
              {result.verification_command && (
                <div className="rounded-xl border border-slate-800 bg-slate-950/90 p-3.5">
                  <div className="mb-1.5 flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-emerald-300">
                      <Terminal className="h-3.5 w-3.5" /> Verification Command
                    </span>
                    <button
                      onClick={() => copy('verify-cmd', result.verification_command)}
                      className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:bg-slate-800"
                    >
                      {copiedKey === 'verify-cmd' ? (
                        <Check className="h-3 w-3 text-emerald-400" />
                      ) : (
                        <Copy className="h-3 w-3" />
                      )}
                      {copiedKey === 'verify-cmd' ? 'Copied Command' : 'Copy Verification Command'}
                    </button>
                  </div>
                  <code className="block overflow-x-auto font-mono text-[11px] text-cyan-300">
                    {result.verification_command}
                  </code>
                </div>
              )}

              {/* Guardrail / Delivery Note */}
              {result.note && (
                <div className="rounded-lg border border-indigo-500/35 bg-indigo-950/25 px-3.5 py-2.5 text-indigo-100">
                  {result.note}
                </div>
              )}
            </>
          )}
        </div>

        {/* Footer */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 px-6 py-3.5">
          <div className="text-[11px] text-slate-400">
            Guardrail: PR bot never auto-merges or pushes directly to default branches.
          </div>
          <div className="flex items-center gap-2">
            {onOpenLivePR && result && result.mode !== 'live' && canWrite && (
              <button
                onClick={onOpenLivePR}
                disabled={loading}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
              >
                <GitPullRequest className="h-3.5 w-3.5" /> Open Live Fix PR
              </button>
            )}
            <button
              onClick={onClose}
              className="rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2 text-xs font-medium text-slate-200 hover:bg-slate-700"
            >
              Close
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
