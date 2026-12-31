import { ShieldAlert } from 'lucide-react';
import type { CBOMProtocolFinding } from '../../../lib';
import { EnvBadge, ReachabilityBadge, SeverityBadge } from '../../../components/ui';
import { EO14412CategoryBadge, EO14412TierBadge, InternetExposedBadge } from './CbomBadges';

const PROTOCOL_STYLE: Record<string, string> = {
  ssh: 'border-indigo-500/45 bg-indigo-500/15 text-indigo-200',
  ike: 'border-fuchsia-500/45 bg-fuchsia-500/15 text-fuchsia-200',
  tls: 'border-cyan-500/45 bg-cyan-500/15 text-cyan-200',
};

const PROTOCOL_CHECK_LABELS: Record<string, string> = {
  'eo14412-ssh-dsa': 'EO 14412: SSH DSA Deprecated',
  'eo14412-ssh-deprecated-dh': 'EO 14412: SSH Deprecated DH',
  'eo14412-ssh-accelerated-ecc': 'EO 14412: SSH Accelerated ECC',
  'eo14412-ike-deprecated-dh': 'EO 14412: IPsec/IKE Deprecated DH',
  'eo14412-ike-accelerated-ecc': 'EO 14412: IPsec/IKE Accelerated ECC',
  'eo14412-tls-weak-dh': 'EO 14412: TLS Weak DH Params',
};

function formatRps(rps?: number): string | null {
  if (!rps || rps <= 0) return null;
  return rps >= 10 ? `${Math.round(rps)} rps` : `${rps.toFixed(1)} rps`;
}

interface Props {
  findings: CBOMProtocolFinding[];
  totalCount: number;
  onSelectApp?: (appId: string) => void;
}

export function CbomProtocolTable({ findings, totalCount, onSelectApp }: Props) {
  if (totalCount === 0) return null;

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-5 py-3.5">
        <div className="flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 text-rose-400" />
          <h3 className="text-sm font-semibold text-white">
            SSH / IPsec IKE / TLS-DH Protocol Findings ({findings.length})
          </h3>
        </div>
        <span className="text-xs text-slate-400">
          Passive read-only daemon &amp; cryptographic config audits (EO 14412)
        </span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 uppercase text-slate-400">
            <tr>
              <th className="px-4 py-2.5">Protocol &amp; Check</th>
              <th className="px-4 py-2.5">Application &amp; Host</th>
              <th className="px-4 py-2.5">EO 14412 Tier</th>
              <th className="px-4 py-2.5">Finding &amp; Remediation</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {findings.map((f, idx) => {
              const proto = (f.protocol || 'ssh').toLowerCase();
              const protoClass = PROTOCOL_STYLE[proto] || 'border-slate-700 bg-slate-800 text-slate-200';
              const rpsLabel = formatRps(f.otel_rps);
              return (
                <tr key={f.id ?? `${f.check_id}-${f.host_id}-${idx}`} className="hover:bg-slate-800/30">
                  <td className="px-4 py-2.5 align-top">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span
                        className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase ${protoClass}`}
                      >
                        {proto.toUpperCase()}
                      </span>
                      <SeverityBadge severity={f.severity} />
                    </div>
                    <div className="mt-1 font-medium text-slate-100">
                      {PROTOCOL_CHECK_LABELS[f.check_id] || f.check_id}
                    </div>
                    <div className="font-mono text-[10px] text-slate-500">{f.check_id}</div>
                  </td>

                  <td className="px-4 py-2.5 align-top">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {onSelectApp && f.app_id ? (
                        <button
                          type="button"
                          onClick={() => onSelectApp(f.app_id)}
                          className="font-semibold text-indigo-300 hover:underline"
                        >
                          {f.app_name}
                        </button>
                      ) : (
                        <span className="font-semibold text-slate-100">{f.app_name}</span>
                      )}
                      {f.environment && <EnvBadge env={f.environment} />}
                    </div>
                    <div className="mt-0.5 font-mono text-[10px] text-slate-400">{f.hostname || '-'}</div>
                    <div className="mt-1 flex flex-wrap items-center gap-1">
                      {f.internet_exposed ? (
                        <InternetExposedBadge exposed={true} />
                      ) : (
                        <ReachabilityBadge reachability={f.exposure} />
                      )}
                      {rpsLabel && (
                        <span className="inline-flex items-center rounded border border-cyan-500/35 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-cyan-200">
                          OTel {rpsLabel}
                        </span>
                      )}
                    </div>
                  </td>

                  <td className="px-4 py-2.5 align-top">
                    <div className="flex flex-wrap items-center gap-1">
                      <EO14412TierBadge tier={f.eo14412_tier} guidance={f.eo14412_guidance} />
                      <EO14412CategoryBadge category={f.eo14412_category} />
                    </div>
                    {f.eo14412_guidance && (
                      <div className="mt-1 max-w-[220px] text-[10px] text-slate-400">{f.eo14412_guidance}</div>
                    )}
                  </td>

                  <td className="px-4 py-2.5 align-top">
                    <div className="font-semibold text-slate-100">{f.title}</div>
                    <div className="mt-0.5 text-[11px] text-slate-300">{f.detail}</div>
                    {f.remediation && (
                      <div className="mt-1.5 rounded border border-emerald-500/20 bg-emerald-950/15 px-2.5 py-1 text-[11px] text-emerald-200">
                        Action: {f.remediation}
                      </div>
                    )}
                  </td>
                </tr>
              );
            })}
            {findings.length === 0 && (
              <tr>
                <td colSpan={4} className="px-4 py-6 text-center text-slate-500">
                  No protocol findings matched the current filter.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
