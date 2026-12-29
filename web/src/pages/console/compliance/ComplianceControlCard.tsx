import { AlertTriangle, CheckCircle2, XCircle } from 'lucide-react';
import type { ComplianceControl, ComplianceFrameworkInfo, ComplianceReport } from '../../../lib';

const STATUS_STYLE: Record<string, { Icon: typeof CheckCircle2; color: string }> = {
  PASS: { Icon: CheckCircle2, color: 'border-emerald-500/30 bg-emerald-950/10 text-emerald-300' },
  WARN: { Icon: AlertTriangle, color: 'border-amber-500/40 bg-amber-950/15 text-amber-300' },
  FAIL: { Icon: XCircle, color: 'border-rose-500/45 bg-rose-950/20 text-rose-300' },
};

export function ComplianceSummaryCard({
  report,
  activeFwMeta,
  isCustomSource,
}: {
  report: ComplianceReport;
  activeFwMeta?: ComplianceFrameworkInfo;
  isCustomSource: boolean;
}) {
  return (
    <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-base font-bold text-white">{report.title}</h2>
            <span
              className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                isCustomSource
                  ? 'border-fuchsia-500/45 bg-fuchsia-500/15 text-fuchsia-200'
                  : 'border-indigo-500/35 bg-indigo-500/15 text-indigo-200'
              }`}
            >
              {isCustomSource ? 'Custom YAML' : 'Built-in'}
            </span>
          </div>
          {activeFwMeta?.description && <p className="mt-1 text-xs text-slate-300">{activeFwMeta.description}</p>}
          <div className="mt-1.5 flex flex-wrap items-center gap-3 font-mono text-[11px] text-slate-400">
            <span>Generated: {report.generated_at}</span>
            <span>·</span>
            <span title="Tamper-evident SHA-256 digest over canonical control evidence">
              SHA-256:{' '}
              <strong className="text-emerald-300">
                {report.sha256_digest ? `${report.sha256_digest.slice(0, 16)}…` : '—'}
              </strong>
            </span>
          </div>
        </div>
        <div className="flex items-center gap-4">
          <div className="text-right">
            <div className="text-3xl font-extrabold text-white">{report.score_percent}%</div>
            <div className="font-mono text-[11px] text-slate-400">
              <span className="text-emerald-400">{report.passed_controls} PASS</span> ·{' '}
              <span className="text-amber-400">{report.warn_controls} WARN</span> ·{' '}
              <span className="text-rose-400">{report.failed_controls} FAIL</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export function ComplianceControlsList({ controls }: { controls: ComplianceControl[] }) {
  return (
    <div className="space-y-2.5">
      {controls.map((c) => {
        const { Icon, color } = STATUS_STYLE[c.status] || STATUS_STYLE.FAIL;
        return (
          <div key={c.id} className={`rounded-xl border p-4 ${color}`}>
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="flex items-start gap-3">
                <Icon className="mt-0.5 h-4 w-4 shrink-0" />
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded bg-slate-950/80 px-1.5 py-0.5 font-mono text-[10px] font-bold">
                      {c.id}
                    </span>
                    <span className="font-mono text-[11px] text-slate-400">{c.article}</span>
                    <span className="text-sm font-semibold text-white">{c.title}</span>
                  </div>
                  <p className="mt-1 text-xs text-slate-300">{c.details}</p>
                  {c.affected_apps && c.affected_apps.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {c.affected_apps.map((app) => (
                        <span
                          key={app}
                          className="rounded border border-slate-700/80 bg-slate-950/80 px-2 py-0.5 font-mono text-[11px] text-slate-200"
                        >
                          {app}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              </div>
              <div className="shrink-0 text-right">
                <span className="rounded bg-slate-950/80 px-2 py-0.5 font-mono text-xs font-bold">{c.status}</span>
                <div className="mt-1 font-mono text-[11px] text-slate-300">{c.metric}</div>
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
}
