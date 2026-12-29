import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Cpu,
  Download,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { api } from '../api';
import type { CBOMReport } from '../types';
import {
  CertStatusBadge,
  EnvBadge,
  QuantumStatusBadge,
  ReachabilityBadge,
  SeverityBadge,
} from './Badges';

interface Props {
  onSelectApp?: (appId: string) => void;
}

type StatusFilter = 'all' | 'weak_classic' | 'quantum_vulnerable' | 'quantum_safe';

export function CBOMPage({ onSelectApp }: Props) {
  const [report, setReport] = useState<CBOMReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [query, setQuery] = useState('');

  const load = useCallback(() => {
    setLoading(true);
    setError('');
    api
      .getCBOM()
      .then((res) => {
        setReport(res);
        setError('');
      })
      .catch((e) => {
        setReport(null);
        setError(String(e));
      })
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const summary = report?.summary;
  const algorithms = report?.algorithms || [];
  const certificates = report?.certificates || [];
  const cryptoLibraries = report?.crypto_libraries || [];
  const migrations = report?.priority_migrations || [];

  const maxAlgoCount = useMemo(() => {
    return algorithms.reduce((acc, item) => Math.max(acc, item.count || 0), 1);
  }, [algorithms]);

  const normalizedQuery = query.trim().toLowerCase();

  const filteredCerts = useMemo(() => {
    return certificates.filter((c) => {
      if (statusFilter !== 'all' && (c.quantum_status || 'quantum_vulnerable') !== statusFilter) {
        return false;
      }
      if (!normalizedQuery) return true;
      const hay = [
        c.subject_cn,
        c.app_name,
        c.hostname,
        c.issuer,
        c.public_key_algo,
        c.signature_algo,
        c.tls_version,
        c.cipher_suite,
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return hay.includes(normalizedQuery);
    });
  }, [certificates, statusFilter, normalizedQuery]);

  const filteredLibs = useMemo(() => {
    return cryptoLibraries.filter((lib) => {
      if (statusFilter !== 'all' && (lib.quantum_status || 'quantum_vulnerable') !== statusFilter) {
        return false;
      }
      if (!normalizedQuery) return true;
      const hay = [lib.name, lib.version, lib.family, lib.app_name, lib.hostname, lib.ecosystem]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return hay.includes(normalizedQuery);
    });
  }, [cryptoLibraries, statusFilter, normalizedQuery]);

  if (loading) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-12 text-center text-sm text-slate-400">
        Analyzing live Cryptography Bill of Materials (CycloneDX 1.6 CBOM)...
      </div>
    );
  }

  if (error || !report) {
    return (
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
        <span>Failed to load Cryptography &amp; PQC CBOM report: {error || 'Unknown error'}</span>
        <button
          onClick={load}
          className="inline-flex items-center gap-1.5 rounded-lg border border-rose-400/40 bg-rose-500/20 px-3 py-1.5 font-semibold text-rose-100 transition hover:bg-rose-500/30"
        >
          <RefreshCw className="h-3.5 w-3.5" /> Retry
        </button>
      </div>
    );
  }

  const score = Math.max(0, Math.min(100, summary?.quantum_readiness_score ?? 0));
  const totalAssets = summary?.total_crypto_assets ?? 0;
  const weakClassic = summary?.weak_classic_count ?? 0;
  const quantumVulnerable = summary?.quantum_vulnerable_count ?? 0;
  const quantumSafe = summary?.quantum_safe_count ?? 0;
  const cryptoLibCount = summary?.crypto_libraries_count ?? cryptoLibraries.length;
  const weakTLSCount = summary?.weak_tls_count ?? 0;
  const expiringCertsCount = summary?.expiring_certs_count ?? 0;

  const scoreTone =
    score >= 80
      ? {
          ring: 'border-emerald-500/40 bg-emerald-950/20',
          text: 'text-emerald-300',
          bar: 'bg-emerald-500',
          label: 'PQC Ready',
        }
      : score >= 50
      ? {
          ring: 'border-amber-500/40 bg-amber-950/20',
          text: 'text-amber-300',
          bar: 'bg-amber-400',
          label: 'Transition Required',
        }
      : {
          ring: 'border-rose-500/45 bg-rose-950/25',
          text: 'text-rose-300',
          bar: 'bg-rose-500',
          label: 'Urgent Crypto Remediation',
        };

  const isEmpty = totalAssets === 0 && certificates.length === 0 && cryptoLibraries.length === 0;

  return (
    <div className="space-y-6">
      {/* Hero Quantum-Readiness Banner + Export */}
      <div className={`rounded-2xl border p-5 ${scoreTone.ring}`}>
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <KeyRound className="h-5 w-5 text-indigo-400" />
              <h2 className="text-base font-bold text-white">
                Cryptography &amp; Post-Quantum Readiness (CBOM)
              </h2>
              <span className="rounded-md border border-indigo-400/40 bg-indigo-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-indigo-200">
                CycloneDX {report.spec_version || '1.6'}
              </span>
              <span className={`rounded-md border border-current/30 bg-slate-950/60 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${scoreTone.text}`}>
                {scoreTone.label}
              </span>
            </div>
            <p className="text-xs text-slate-300">
              Live cryptographic asset inventory across TLS/X.509 certificates, negotiated TLS ciphers, and in-memory crypto libraries (OpenSSL, BoringSSL, BouncyCastle, Go stdlib).
            </p>
            <div className="font-mono text-[11px] text-slate-400">
              Generated: {report.generated_at || '—'} · {weakTLSCount} weak TLS · {expiringCertsCount} expiring/expired cert(s)
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-4">
            <div className="min-w-[160px] rounded-xl border border-slate-800/80 bg-slate-950/75 px-4 py-3 text-right">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                Quantum-Readiness Score
              </div>
              <div className={`mt-0.5 font-mono text-3xl font-extrabold ${scoreTone.text}`}>
                {score}
                <span className="text-sm font-medium text-slate-500">/100</span>
              </div>
              <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className={`h-full rounded-full transition-all ${scoreTone.bar}`}
                  style={{ width: `${score}%` }}
                />
              </div>
            </div>

            <a
              href={api.getCBOMExportUrl()}
              download="karon-cbom-1.6.cdx.json"
              className="inline-flex items-center gap-2 rounded-xl border border-indigo-400/50 bg-indigo-600 px-4 py-2.5 text-xs font-semibold text-white shadow-lg shadow-indigo-950/40 transition hover:bg-indigo-500"
            >
              <Download className="h-4 w-4" />
              Export CycloneDX 1.6 CBOM (.json)
            </a>
          </div>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <button
          onClick={() => setStatusFilter('all')}
          className={`rounded-xl border p-4 text-left transition ${
            statusFilter === 'all'
              ? 'border-indigo-500/50 bg-indigo-950/25'
              : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
          }`}
        >
          <div className="text-[11px] font-medium text-slate-400">Total Crypto Assets</div>
          <div className="mt-1 font-mono text-2xl font-bold text-white">{totalAssets}</div>
          <div className="mt-0.5 text-[10px] text-slate-500">
            {certificates.length} certs · {cryptoLibraries.length} libs
          </div>
        </button>

        <button
          onClick={() => setStatusFilter(statusFilter === 'weak_classic' ? 'all' : 'weak_classic')}
          className={`rounded-xl border p-4 text-left transition ${
            statusFilter === 'weak_classic'
              ? 'border-rose-500/60 bg-rose-950/35'
              : 'border-rose-500/30 bg-rose-950/15 hover:border-rose-500/50'
          }`}
        >
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-rose-300">
            <ShieldAlert className="h-3.5 w-3.5" /> Weak Classic (Action Now)
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-rose-200">{weakClassic}</div>
          <div className="mt-0.5 text-[10px] text-rose-300/75">RSA &lt; 2048, SHA-1, TLS 1.0/1.1</div>
        </button>

        <button
          onClick={() =>
            setStatusFilter(statusFilter === 'quantum_vulnerable' ? 'all' : 'quantum_vulnerable')
          }
          className={`rounded-xl border p-4 text-left transition ${
            statusFilter === 'quantum_vulnerable'
              ? 'border-amber-500/60 bg-amber-950/35'
              : 'border-amber-500/30 bg-amber-950/15 hover:border-amber-500/50'
          }`}
        >
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-amber-300">
            <AlertTriangle className="h-3.5 w-3.5" /> Quantum-Vulnerable (RSA/ECDSA)
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-amber-200">{quantumVulnerable}</div>
          <div className="mt-0.5 text-[10px] text-amber-300/75">Shor-vulnerable classical keys</div>
        </button>

        <button
          onClick={() => setStatusFilter(statusFilter === 'quantum_safe' ? 'all' : 'quantum_safe')}
          className={`rounded-xl border p-4 text-left transition ${
            statusFilter === 'quantum_safe'
              ? 'border-emerald-500/60 bg-emerald-950/35'
              : 'border-emerald-500/30 bg-emerald-950/15 hover:border-emerald-500/50'
          }`}
        >
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-emerald-300">
            <ShieldCheck className="h-3.5 w-3.5" /> Quantum-Safe
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-emerald-200">{quantumSafe}</div>
          <div className="mt-0.5 text-[10px] text-emerald-300/75">ML-DSA / ML-KEM / PQC-ready libs</div>
        </button>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-cyan-300">
            <Cpu className="h-3.5 w-3.5" /> Crypto Libraries
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-white">{cryptoLibCount}</div>
          <div className="mt-0.5 text-[10px] text-slate-400">
            {cryptoLibraries.filter((l) => l.loaded_in_memory).length} confirmed loaded in memory
          </div>
        </div>
      </div>

      {isEmpty ? (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-10 text-center">
          <Lock className="mx-auto h-8 w-8 text-slate-600" />
          <h3 className="mt-3 text-sm font-semibold text-white">No cryptographic assets discovered yet</h3>
          <p className="mt-1 text-xs text-slate-400">
            Once Karon agents scan TLS certificates, listening ports, or SBOM cryptographic libraries, your CycloneDX 1.6 CBOM and PQC readiness score will populate here automatically.
          </p>
        </div>
      ) : (
        <>
          {/* Algorithm & Key-Size Breakdown + Priority Migration Queue */}
          <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
            {/* Algorithm Breakdown */}
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 xl:col-span-5">
              <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
                <h3 className="text-sm font-semibold text-white">Algorithm &amp; Key-Size Breakdown</h3>
                <span className="font-mono text-[11px] text-slate-400">
                  {algorithms.length} distinct
                </span>
              </div>
              <div className="divide-y divide-slate-800/70 p-4">
                {algorithms.length === 0 ? (
                  <div className="py-6 text-center text-xs text-slate-500">
                    No certificate key algorithms recorded yet.
                  </div>
                ) : (
                  algorithms.map((algo, idx) => {
                    const pct = Math.max(6, Math.round(((algo.count || 0) / maxAlgoCount) * 100));
                    const barColor =
                      algo.quantum_status === 'quantum_safe'
                        ? 'bg-emerald-500'
                        : algo.quantum_status === 'weak_classic'
                        ? 'bg-rose-500'
                        : 'bg-amber-400';
                    return (
                      <div key={`${algo.algorithm}-${algo.quantum_status}-${idx}`} className="py-3 first:pt-0 last:pb-0">
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono font-semibold text-slate-100">
                              {algo.algorithm || 'UNKNOWN'}
                            </span>
                            {algo.key_size_bits > 0 && (
                              <span className="font-mono text-[10px] text-slate-400">
                                {algo.key_size_bits}-bit
                              </span>
                            )}
                            <QuantumStatusBadge status={algo.quantum_status} />
                          </div>
                          <span className="font-mono font-bold text-slate-200">{algo.count}</span>
                        </div>
                        <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                          <div className={`h-full rounded-full ${barColor}`} style={{ width: `${pct}%` }} />
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </div>

            {/* Priority Migration Queue */}
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 xl:col-span-7">
              <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
                <h3 className="text-sm font-semibold text-white">
                  Priority PQC &amp; Weak-Crypto Migration Queue ({migrations.length})
                </h3>
                <span className="text-[11px] text-slate-400">Ranked by exposure, tier &amp; crypto risk</span>
              </div>
              <div className="divide-y divide-slate-800/70">
                {migrations.length === 0 ? (
                  <div className="px-5 py-8 text-center text-xs text-emerald-300">
                    Zero weak classical or urgent PQC migration items detected in your current scope.
                  </div>
                ) : (
                  migrations.slice(0, 10).map((m) => (
                    <div key={`${m.priority}-${m.app_id}-${m.target}`} className="space-y-1.5 px-5 py-3.5 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] font-bold text-slate-300">
                            #{m.priority}
                          </span>
                          <SeverityBadge severity={m.severity} />
                          {onSelectApp && m.app_id ? (
                            <button
                              onClick={() => onSelectApp(m.app_id)}
                              className="font-semibold text-indigo-300 hover:underline"
                            >
                              {m.app_name || m.app_id}
                            </button>
                          ) : (
                            <span className="font-semibold text-white">{m.app_name || m.app_id}</span>
                          )}
                          <EnvBadge env={m.environment} />
                          <ReachabilityBadge reachability={m.exposure} />
                          <span className="rounded border border-slate-700 bg-slate-950/70 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-400">
                            {m.asset_type}
                          </span>
                        </div>
                        <QuantumStatusBadge status={m.quantum_status} />
                      </div>
                      <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-300">
                        <span>{m.target}</span>
                        <span className="text-slate-600">·</span>
                        <span className="text-amber-300">{m.current_crypto}</span>
                      </div>
                      <p className="text-slate-300">{m.reason}</p>
                      <div className="rounded-lg border border-emerald-500/20 bg-emerald-950/15 px-3 py-1.5 text-[11px] text-emerald-200">
                        Action: {m.recommendation}
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>

          {/* Search & Status Filter Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1.5">
              {(
                [
                  { id: 'all', label: 'All Assets' },
                  { id: 'weak_classic', label: 'Weak Classic' },
                  { id: 'quantum_vulnerable', label: 'Quantum-Vulnerable' },
                  { id: 'quantum_safe', label: 'Quantum-Safe' },
                ] as const
              ).map((f) => (
                <button
                  key={f.id}
                  onClick={() => setStatusFilter(f.id)}
                  className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                    statusFilter === f.id
                      ? 'bg-indigo-600 text-white'
                      : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
                  }`}
                >
                  {f.label}
                </button>
              ))}
            </div>
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter certs & crypto libraries (RSA, OpenSSL, TLS 1.2, host...)"
              className="w-full max-w-sm rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
            />
          </div>

          {/* Certificates Table */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/60">
            <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
              <div className="flex items-center gap-2">
                <Lock className="h-4 w-4 text-cyan-400" />
                <h3 className="text-sm font-semibold text-white">
                  TLS / X.509 Certificates ({filteredCerts.length})
                </h3>
              </div>
              <span className="text-xs text-slate-400">
                Public key, key size, negotiated TLS version &amp; cipher suite
              </span>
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
                  {filteredCerts.map((cert) => (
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
                          {cert.public_key_algo || '—'}
                          {cert.key_size_bits ? `-${cert.key_size_bits} (${cert.key_size_bits} bits)` : ''}
                        </div>
                        <div className={`text-[10px] ${cert.weak_algo ? 'text-rose-400' : 'text-slate-500'}`}>
                          {cert.signature_algo || '—'}
                          {cert.is_self_signed ? ' · self-signed' : ''}
                        </div>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-300">
                        <div>{cert.tls_version || '—'}</div>
                        <div className="max-w-[220px] truncate text-[10px] text-slate-500" title={cert.cipher_suite || ''}>
                          {cert.cipher_suite || '—'}
                        </div>
                      </td>
                      <td className="px-4 py-2.5">
                        <CertStatusBadge status={cert.status} days={cert.days_until_expiry} />
                        <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                          {cert.not_after ? cert.not_after.slice(0, 10) : '—'}
                        </div>
                      </td>
                      <td className="px-4 py-2.5">
                        <QuantumStatusBadge status={cert.quantum_status} />
                      </td>
                    </tr>
                  ))}
                  {filteredCerts.length === 0 && (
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

          {/* Crypto Libraries Table */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/60">
            <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
              <div className="flex items-center gap-2">
                <Cpu className="h-4 w-4 text-indigo-400" />
                <h3 className="text-sm font-semibold text-white">
                  Cryptographic Libraries in SBOM ({filteredLibs.length})
                </h3>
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
                  {filteredLibs.map((lib, idx) => (
                    <tr
                      key={`${lib.app_id}-${lib.host_id}-${lib.name}-${lib.version}-${idx}`}
                      className="hover:bg-slate-800/30"
                    >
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
                        <div className="font-mono text-[10px] text-slate-500">{lib.hostname || '—'}</div>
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
                      </td>
                    </tr>
                  ))}
                  {filteredLibs.length === 0 && (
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
        </>
      )}
    </div>
  );
}
