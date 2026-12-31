import { Cpu, Lock } from 'lucide-react';
import type { CBOMCryptoLibrary, TLSCertView } from '../../../lib';
import { CertStatusBadge, EnvBadge, QuantumStatusBadge } from '../../../components/ui';
import { CbomCertSignalBadges, CbomEO14412RowBadges, CbomLibPqcBadges } from './CbomBadges';

export function CbomCertsTable({
  certs,
  onSelectApp,
}: {
  certs: TLSCertView[];
  onSelectApp?: (appId: string) => void;
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60">
      <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
        <div className="flex items-center gap-2">
          <Lock className="h-4 w-4 text-cyan-400" />
          <h3 className="text-sm font-semibold text-white">TLS / X.509 Certificates ({certs.length})</h3>
        </div>
        <span className="text-xs text-slate-400">Public key, key size, negotiated TLS version &amp; cipher suite</span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 uppercase text-slate-400">
            <tr>
              <th className="px-4 py-2.5">Subject CN / App</th>
              <th className="px-4 py-2.5">Host / Port</th>
              <th className="px-4 py-2.5">Algorithm &amp; Key Size</th>
              <th className="px-4 py-2.5">TLS / Cipher Suite</th>
              <th className="px-4 py-2.5">Expiry</th>
              <th className="px-4 py-2.5">Quantum Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {certs.map((cert) => (
              <tr key={cert.id} className="hover:bg-slate-800/30">
                <td className="px-4 py-2.5">
                  <div className="font-mono font-semibold text-slate-100">{cert.subject_cn}</div>
                  <div className="mt-0.5 flex items-center gap-1.5 text-[10px] text-slate-400">
                    {onSelectApp && cert.app_id ? (
                      <button
                        onClick={() => onSelectApp(cert.app_id)}
                        className="font-medium text-indigo-300 hover:underline"
                      >
                        {cert.app_name}
                      </button>
                    ) : (
                      <span>{cert.app_name}</span>
                    )}
                    {cert.environment && <EnvBadge env={cert.environment} />}
                  </div>
                </td>
                <td className="px-4 py-2.5 font-mono text-slate-300">
                  {cert.hostname}
                  {cert.port > 0 ? `:${cert.port}` : ''}
                  <div className="text-[10px] text-slate-500">{cert.source || 'passive'}</div>
                </td>
                <td className="px-4 py-2.5 font-mono text-slate-200">
                  <div>
                    {cert.public_key_algo || '-'}
                    {cert.key_size_bits ? `-${cert.key_size_bits} (${cert.key_size_bits} bits)` : ''}
                  </div>
                  <div className={`text-[10px] ${cert.weak_algo ? 'text-rose-400' : 'text-slate-500'}`}>
                    {cert.signature_algo || '-'}
                    {cert.is_self_signed ? ' · self-signed' : ''}
                  </div>
                </td>
                <td className="px-4 py-2.5 font-mono text-slate-300">
                  <div>{cert.tls_version || '-'}</div>
                  <div className="max-w-[220px] truncate text-[10px] text-slate-500" title={cert.cipher_suite || ''}>
                    {cert.cipher_suite || '-'}
                  </div>
                  <CbomCertSignalBadges cert={cert} />
                </td>
                <td className="px-4 py-2.5">
                  <CertStatusBadge status={cert.status} days={cert.days_until_expiry} />
                  <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                    {cert.not_after ? cert.not_after.slice(0, 10) : '-'}
                  </div>
                </td>
                <td className="px-4 py-2.5">
                  <QuantumStatusBadge status={cert.quantum_status} />
                  <CbomEO14412RowBadges
                    tier={cert.eo14412_tier}
                    category={cert.eo14412_category}
                    guidance={cert.eo14412_guidance}
                    internetExposed={cert.internet_exposed}
                  />
                </td>
              </tr>
            ))}
            {certs.length === 0 && (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                  No certificates matched the current filter.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function CbomLibrariesTable({
  libs,
  onSelectApp,
}: {
  libs: CBOMCryptoLibrary[];
  onSelectApp?: (appId: string) => void;
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60">
      <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
        <div className="flex items-center gap-2">
          <Cpu className="h-4 w-4 text-indigo-400" />
          <h3 className="text-sm font-semibold text-white">Cryptographic Libraries in SBOM ({libs.length})</h3>
        </div>
        <span className="text-xs text-slate-400">OpenSSL, BoringSSL, BouncyCastle, Go &amp; JVM crypto</span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 uppercase text-slate-400">
            <tr>
              <th className="px-4 py-2.5">Library &amp; Version</th>
              <th className="px-4 py-2.5">Family / Ecosystem</th>
              <th className="px-4 py-2.5">Application &amp; Host</th>
              <th className="px-4 py-2.5">Runtime Memory</th>
              <th className="px-4 py-2.5">Quantum Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {libs.map((lib, idx) => (
              <tr key={`${lib.app_id}-${lib.host_id}-${lib.name}-${lib.version}-${idx}`} className="hover:bg-slate-800/30">
                <td className="px-4 py-2.5 font-mono">
                  <div className="font-semibold text-slate-100">
                    {lib.name}@{lib.version}
                  </div>
                  {lib.purl && (
                    <div className="max-w-[260px] truncate text-[10px] text-slate-500" title={lib.purl}>
                      {lib.purl}
                    </div>
                  )}
                </td>
                <td className="px-4 py-2.5 text-slate-300">
                  <div className="font-medium text-slate-200">{lib.family}</div>
                  <div className="font-mono text-[10px] text-slate-500">{lib.ecosystem || 'native'}</div>
                </td>
                <td className="px-4 py-2.5">
                  <div className="flex flex-wrap items-center gap-1.5">
                    {onSelectApp && lib.app_id ? (
                      <button
                        onClick={() => onSelectApp(lib.app_id)}
                        className="font-semibold text-indigo-300 hover:underline"
                      >
                        {lib.app_name}
                      </button>
                    ) : (
                      <span className="font-semibold text-slate-100">{lib.app_name}</span>
                    )}
                    {lib.environment && <EnvBadge env={lib.environment} />}
                  </div>
                  <div className="font-mono text-[10px] text-slate-500">{lib.hostname || '-'}</div>
                </td>
                <td className="px-4 py-2.5">
                  {lib.loaded_in_memory ? (
                    <span className="inline-flex items-center rounded border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-emerald-300">
                      Loaded in Memory
                    </span>
                  ) : (
                    <span className="inline-flex items-center rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[10px] uppercase text-slate-400">
                      On Disk
                    </span>
                  )}
                </td>
                <td className="px-4 py-2.5">
                  <QuantumStatusBadge status={lib.quantum_status} />
                  <CbomLibPqcBadges lib={lib} />
                  <CbomEO14412RowBadges
                    tier={lib.eo14412_tier}
                    category={lib.eo14412_category}
                    guidance={lib.eo14412_guidance}
                    internetExposed={lib.internet_exposed}
                  />
                </td>
              </tr>
            ))}
            {libs.length === 0 && (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                  No cryptographic libraries matched the current filter.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
