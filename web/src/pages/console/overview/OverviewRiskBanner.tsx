import { Clock } from 'lucide-react';
import type { OverviewResponse } from '../../../lib';

interface Props {
  data: OverviewResponse;
  onNavigate: (tab: string) => void;
}

export function OverviewRiskBanner({ data, onNavigate }: Props) {
  const eolProcs = data.eol_processes || 0;
  const eolHosts = data.eol_hosts || 0;
  const shadowProcs = data.shadow_processes || 0;
  const legacyProcs = data.legacy_processes || 0;
  const certAlerts = (data.expired_certs || 0) + (data.expiring_certs || 0);
  const highRiskLicenses = data.high_risk_licenses || 0;

  if (eolProcs + eolHosts + shadowProcs + legacyProcs + certAlerts + highRiskLicenses === 0) {
    return null;
  }

  return (
    <div className="flex w-full flex-wrap items-center justify-between gap-4 rounded-xl border border-amber-500/35 bg-gradient-to-r from-amber-950/35 via-rose-950/20 to-fuchsia-950/25 px-5 py-3.5 text-left">
      <div className="flex items-center gap-3">
        <Clock className="h-5 w-5 shrink-0 text-amber-400" />
        <div>
          <div className="text-xs font-bold uppercase tracking-wider text-amber-200">
            Legacy, End-of-Life &amp; Risk Radar
          </div>
          <div className="mt-0.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-300">
            <span>
              <strong className="font-mono text-rose-300">{eolProcs}</strong> EOL runtimes
            </span>
            <span>
              <strong className="font-mono text-rose-300">{eolHosts}</strong> EOL hosts
            </span>
            <span>
              <strong className="font-mono text-amber-300">{legacyProcs}</strong> deployed &gt;1 yr ago
            </span>
            <span>
              <strong className="font-mono text-fuchsia-300">{shadowProcs}</strong> shadow / unmapped
            </span>
            {certAlerts > 0 && (
              <button
                onClick={() => onNavigate('compliance')}
                className="underline decoration-rose-400/50 underline-offset-2 hover:text-rose-200"
              >
                <strong className="font-mono text-rose-300">{certAlerts}</strong> TLS certs expired / expiring
              </button>
            )}
            {highRiskLicenses > 0 && (
              <button
                onClick={() => onNavigate('licenses')}
                className="underline decoration-rose-400/50 underline-offset-2 hover:text-rose-200"
              >
                <strong className="font-mono text-rose-300">{highRiskLicenses}</strong> high-risk OSS licenses
              </button>
            )}
          </div>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {certAlerts > 0 && (
          <button
            onClick={() => onNavigate('compliance')}
            className="rounded-lg border border-rose-500/35 bg-rose-950/30 px-2.5 py-1 text-xs font-semibold text-rose-200 hover:bg-rose-950/60"
          >
            TLS &amp; Compliance →
          </button>
        )}
        {highRiskLicenses > 0 && (
          <button
            onClick={() => onNavigate('licenses')}
            className="rounded-lg border border-amber-500/35 bg-amber-950/30 px-2.5 py-1 text-xs font-semibold text-amber-200 hover:bg-amber-950/60"
          >
            License Risk →
          </button>
        )}
        <button
          onClick={() => onNavigate('legacy')}
          className="rounded-lg border border-amber-400/40 bg-amber-500/15 px-2.5 py-1 text-xs font-semibold text-amber-200 hover:bg-amber-500/25"
        >
          Open Legacy Radar →
        </button>
      </div>
    </div>
  );
}
