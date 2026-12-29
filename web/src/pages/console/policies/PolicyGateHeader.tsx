import { Check, ChevronDown, ChevronRight, Code2, Copy, ShieldCheck, Terminal, XCircle } from 'lucide-react';
import type { PolicyEvaluationReport } from '../../../lib';
import { THRESHOLDS } from './policyHelpers';

interface Props {
  report: PolicyEvaluationReport;
  failOn: string;
  schemaOpen: boolean;
  gateCmd: string;
  copiedCmd: boolean;
  onSelectFailOn: (t: string) => void;
  onToggleSchema: () => void;
  onCopyGateCmd: () => void;
}

export function PolicyGateHeader({
  report,
  failOn,
  schemaOpen,
  gateCmd,
  copiedCmd,
  onSelectFailOn,
  onToggleSchema,
  onCopyGateCmd,
}: Props) {
  const passed = report.overall_status === 'PASS';

  return (
    <div
      className={`rounded-xl border p-5 ${
        passed ? 'border-emerald-500/40 bg-emerald-950/20' : 'border-rose-500/45 bg-rose-950/25'
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-start gap-3">
          {passed ? (
            <ShieldCheck className="mt-0.5 h-7 w-7 shrink-0 text-emerald-400" />
          ) : (
            <XCircle className="mt-0.5 h-7 w-7 shrink-0 text-rose-400" />
          )}
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <span
                className={`rounded-md border px-2.5 py-0.5 font-mono text-xs font-bold uppercase ${
                  passed
                    ? 'border-emerald-400/50 bg-emerald-500/20 text-emerald-200'
                    : 'border-rose-400/50 bg-rose-500/20 text-rose-200'
                }`}
              >
                POLICY GATE: {report.overall_status}
              </span>
              <span className="font-mono text-xs text-slate-300">
                {report.passed_rules}/{report.total_rules} rules passing · {report.total_violations} violation(s)
              </span>
            </div>
            <p className="mt-1.5 text-xs text-slate-300">
              Source: <code className="text-indigo-300">{report.policy_source}</code> · Set{' '}
              <code className="text-slate-200">KARON_POLICY_FILE=/etc/karon/policy.yaml</code> on{' '}
              <code className="text-slate-200">karon-server</code> to customize rules.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={onToggleSchema}
            className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-950/35 px-3 py-1.5 text-xs font-medium text-indigo-200 transition hover:bg-indigo-950/60"
          >
            <Code2 className="h-3.5 w-3.5" />
            <span>Custom Policy YAML Schema &amp; Starter Template</span>
            {schemaOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
          </button>

          <div className="flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-950/70 p-1">
            <span className="px-2 text-[11px] font-medium text-slate-400">Fail on:</span>
            {THRESHOLDS.map((t) => (
              <button
                key={t}
                onClick={() => onSelectFailOn(t)}
                className={`rounded-md px-2.5 py-1 text-[11px] font-semibold uppercase transition ${
                  failOn === t ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                }`}
              >
                {t}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/80 px-3.5 py-2.5">
        <div className="flex min-w-0 items-center gap-2">
          <Terminal className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
          <code className="truncate font-mono text-[11px] text-emerald-300">{gateCmd}</code>
        </div>
        <button
          onClick={onCopyGateCmd}
          className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-200 hover:bg-slate-800"
        >
          {copiedCmd ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
          {copiedCmd ? 'Copied CI Gate' : 'Copy CI Gate'}
        </button>
      </div>
    </div>
  );
}
