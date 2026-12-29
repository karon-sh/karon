import { Lock } from 'lucide-react';
import type { TLSCertView } from '../../../lib';
import { CertStatusBadge, QuantumStatusBadge } from '../../../components/ui';

function formatCertAlgoLine(cert: TLSCertView): string {
  const parts: string[] = [];
  if (cert.public_key_algo) {
    parts.push(`${cert.public_key_algo}${cert.key_size_bits ? `-${cert.key_size_bits}` : ''}`);
  }
  const sig = `${cert.signature_algo}${cert.weak_algo ? ' (WEAK)' : ''}`;
  parts.push(sig);
  if (cert.tls_version) parts.push(cert.tls_version);
  if (cert.is_self_signed) parts.push('self-signed');
  return parts.join(' · ');
}

export function ComplianceCertsTable({ certs }: { certs: TLSCertView[] }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60">
      <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
        <div className="flex items-center gap-2">
          <Lock className="h-4 w-4 text-cyan-400" />
          <h3 className="text-sm font-semibold text-white">Discovered TLS / X.509 Certificates ({certs.length})</h3>
        </div>
        <span className="text-xs text-slate-400">Passive config/PEM + loopback TLS inspection</span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 uppercase text-slate-400">
            <tr>
              <th className="px-4 py-2.5">Subject CN</th>
              <th className="px-4 py-2.5">Host / Port</th>
              <th className="px-4 py-2.5">Issuer &amp; Algorithm</th>
              <th className="px-4 py-2.5">Expires</th>
              <th className="px-4 py-2.5">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {certs.map((cert) => (
              <tr key={cert.id} className="hover:bg-slate-800/30">
                <td className="px-4 py-2.5 font-mono font-semibold text-slate-100">
                  {cert.subject_cn}
                  <div className="text-[10px] font-normal text-slate-500">{cert.app_name}</div>
                </td>
                <td className="px-4 py-2.5 font-mono text-slate-300">
                  {cert.hostname}
                  {cert.port > 0 ? `:${cert.port}` : ''}
                  <div className="text-[10px] text-slate-500">{cert.source}</div>
                </td>
                <td className="px-4 py-2.5 text-slate-300">
                  <div>{cert.issuer}</div>
                  <div className={`font-mono text-[10px] ${cert.weak_algo ? 'text-rose-400' : 'text-slate-500'}`}>
                    {formatCertAlgoLine(cert)}
                  </div>
                </td>
                <td className="px-4 py-2.5 font-mono text-slate-300">
                  {cert.not_after ? cert.not_after.slice(0, 10) : '—'}
                </td>
                <td className="px-4 py-2.5">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <CertStatusBadge status={cert.status} days={cert.days_until_expiry} />
                    {cert.quantum_status && <QuantumStatusBadge status={cert.quantum_status} />}
                  </div>
                </td>
              </tr>
            ))}
            {certs.length === 0 && (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                  No TLS certificates reported yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
