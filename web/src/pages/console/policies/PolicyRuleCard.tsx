import { CheckCircle2, ChevronDown, ChevronRight, XCircle } from 'lucide-react';
import type { PolicyRuleResult } from '../../../lib';
import { EnvBadge, SeverityBadge } from '../../../components/ui';
import { formatMatchPredicates } from './policyHelpers';

interface Props {
  result: PolicyRuleResult;
  isOpen: boolean;
  onToggle: () => void;
  onSelectApp: (appId: string) => void;
}

export function PolicyRuleCard({ result: res, isOpen, onToggle, onSelectApp }: Props) {
  const isPass = res.status === 'PASS';
  const predicateChips = formatMatchPredicates(res.rule.match);
  const violations = res.violations || [];

  return (
    <div
      className={`overflow-hidden rounded-xl border bg-slate-900/60 ${
        isPass ? 'border-slate-800' : 'border-rose-500/35'
      }`}
    >
      <button
        onClick={onToggle}
        className="flex w-full items-center justify-between gap-3 px-5 py-4 text-left transition hover:bg-slate-800/35"
      >
        <div className="flex min-w-0 items-start gap-3">
          {isOpen ? (
            <ChevronDown className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
          ) : (
            <ChevronRight className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
          )}
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-semibold text-white">{res.rule.name}</span>
              <SeverityBadge severity={res.rule.severity} />
              <code className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                {res.rule.id}
              </code>
              {res.rule.type && (
                <code className="rounded border border-indigo-500/30 bg-indigo-500/10 px-1.5 py-0.5 font-mono text-[10px] text-indigo-300">
                  {res.rule.type}
                </code>
              )}
            </div>
            <p className="mt-1 text-xs text-slate-400">{res.rule.description}</p>
            {predicateChips.length > 0 && (
              <div className="mt-2 flex flex-wrap items-center gap-1.5">
                <span className="font-mono text-[10px] font-semibold uppercase text-slate-500">Match:</span>
                {predicateChips.map((chip) => (
                  <span
                    key={`${chip.key}-${chip.value}`}
                    className="inline-flex items-center gap-1 rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] text-cyan-200"
                  >
                    <span className="text-cyan-400">{chip.key}:</span>
                    <span>{chip.value}</span>
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-2">
          {isPass ? (
            <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 font-mono text-xs font-semibold text-emerald-300">
              <CheckCircle2 className="h-3.5 w-3.5" /> PASS
            </span>
          ) : (
            <span className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/15 px-2.5 py-1 font-mono text-xs font-semibold text-rose-200">
              <XCircle className="h-3.5 w-3.5" /> FAIL ({res.violation_count})
            </span>
          )}
        </div>
      </button>

      {isOpen && (
        <div className="border-t border-slate-800/80 bg-slate-950/50 px-5 py-3">
          {violations.length === 0 ? (
            <div className="py-2 text-xs text-emerald-300">All monitored workloads satisfy this policy rule.</div>
          ) : (
            <div className="divide-y divide-slate-800/70">
              {violations.map((v, idx) => (
                <div key={idx} className="flex flex-wrap items-start justify-between gap-3 py-3 text-xs">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        onClick={() => onSelectApp(v.app_id)}
                        className="font-semibold text-indigo-300 hover:underline"
                      >
                        {v.app_name}
                      </button>
                      <EnvBadge env={v.environment} />
                      {v.team && <span className="text-slate-500">team: {v.team}</span>}
                    </div>
                    <div className="text-slate-200">{v.message}</div>
                    <div className="font-mono text-[11px] text-slate-400">Target: {v.target}</div>
                  </div>
                  <div className="rounded-lg border border-emerald-500/25 bg-emerald-950/20 px-3 py-1.5 text-[11px] text-emerald-200">
                    Fix: {v.remediation}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
