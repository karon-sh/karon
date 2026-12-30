import { AlertTriangle, Cpu, Download, KeyRound, ShieldAlert, ShieldCheck } from 'lucide-react';
import { api } from '../../../lib';
import type { CBOMReport } from '../../../lib';

export type CbomStatusFilter = 'all' | 'weak_classic' | 'quantum_vulnerable' | 'quantum_safe';

function getScoreTone(score: number) {
  if (score >= 80) {
    return {
      ring: 'border-emerald-500/40 bg-emerald-950/20',
      text: 'text-emerald-300',
      bar: 'bg-emerald-500',
      label: 'PQC Ready',
    };
  }
  if (score >= 50) {
    return {
      ring: 'border-amber-500/40 bg-amber-950/20',
      text: 'text-amber-300',
      bar: 'bg-amber-400',
      label: 'Transition Required',
    };
  }
  return {
    ring: 'border-rose-500/45 bg-rose-950/25',
    text: 'text-rose-300',
    bar: 'bg-rose-500',
    label: 'Urgent Crypto Remediation',
  };
}

interface Props {
  report: CBOMReport;
  statusFilter: CbomStatusFilter;
  onStatusFilterChange: (next: CbomStatusFilter) => void;
}

export function CbomHeroBanner({ report, statusFilter, onStatusFilterChange }: Props) {
  const summary = report.summary;
  const certificates = report.certificates || [];
  const cryptoLibraries = report.crypto_libraries || [];
  const score = Math.max(0, Math.min(100, summary?.quantum_readiness_score ?? 0));
  const scoreTone = getScoreTone(score);
  const hybridPqcCount = summary?.hybrid_pqc_count ?? 0;
  const legacyFallbackCount = summary?.legacy_fallback_count ?? 0;
  const unverifiedChainCount = summary?.unverified_chain_count ?? 0;
  const toggleFilter = (target: CbomStatusFilter) =>
    onStatusFilterChange(statusFilter === target ? 'all' : target);

  return (
    <>
      <div className={`rounded-2xl border p-5 ${scoreTone.ring}`}>
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <KeyRound className="h-5 w-5 text-indigo-400" />
              <h2 className="text-base font-bold text-white">Cryptography &amp; Post-Quantum Readiness (CBOM)</h2>
              <span className="rounded-md border border-indigo-400/40 bg-indigo-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-indigo-200">
                CycloneDX {report.spec_version || '1.6'}
              </span>
              <span
                className={`rounded-md border border-current/30 bg-slate-950/60 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${scoreTone.text}`}
              >
                {scoreTone.label}
              </span>
            </div>
            <p className="text-xs text-slate-300">
              Live cryptographic asset inventory across TLS/X.509 certificates, negotiated TLS ciphers, and in-memory
              crypto libraries (OpenSSL, BoringSSL, BouncyCastle, Go stdlib).
            </p>
            <div className="font-mono text-[11px] text-slate-400">
              Generated: {report.generated_at || '—'} · {summary?.weak_tls_count ?? 0} weak TLS ·{' '}
              {summary?.expiring_certs_count ?? 0} expiring/expired cert(s)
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
                <div className={`h-full rounded-full transition-all ${scoreTone.bar}`} style={{ width: `${score}%` }} />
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

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <button
          onClick={() => onStatusFilterChange('all')}
          className={`rounded-xl border p-4 text-left transition ${
            statusFilter === 'all'
              ? 'border-indigo-500/50 bg-indigo-950/25'
              : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
          }`}
        >
          <div className="text-[11px] font-medium text-slate-400">Total Crypto Assets</div>
          <div className="mt-1 font-mono text-2xl font-bold text-white">{summary?.total_crypto_assets ?? 0}</div>
          <div className="mt-0.5 text-[10px] text-slate-500">
            {certificates.length} certs · {cryptoLibraries.length} libs
          </div>
        </button>

        <button
          onClick={() => toggleFilter('weak_classic')}
          className={`rounded-xl border p-4 text-left transition ${
            statusFilter === 'weak_classic'
              ? 'border-rose-500/60 bg-rose-950/35'
              : 'border-rose-500/30 bg-rose-950/15 hover:border-rose-500/50'
          }`}
        >
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-rose-300">
            <ShieldAlert className="h-3.5 w-3.5" /> Weak Classic (Action Now)
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-rose-200">{summary?.weak_classic_count ?? 0}</div>
          <div className="mt-0.5 text-[10px] text-rose-300/75">RSA &lt; 2048, SHA-1, TLS 1.0/1.1</div>
        </button>

        <button
          onClick={() => toggleFilter('quantum_vulnerable')}
          className={`rounded-xl border p-4 text-left transition ${
            statusFilter === 'quantum_vulnerable'
              ? 'border-amber-500/60 bg-amber-950/35'
              : 'border-amber-500/30 bg-amber-950/15 hover:border-amber-500/50'
          }`}
        >
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-amber-300">
            <AlertTriangle className="h-3.5 w-3.5" /> Quantum-Vulnerable (RSA/ECDSA)
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-amber-200">
            {summary?.quantum_vulnerable_count ?? 0}
          </div>
          <div className="mt-0.5 text-[10px] text-amber-300/75">Shor-vulnerable classical keys</div>
        </button>

        <button
          onClick={() => toggleFilter('quantum_safe')}
          className={`rounded-xl border p-4 text-left transition ${
            statusFilter === 'quantum_safe'
              ? 'border-emerald-500/60 bg-emerald-950/35'
              : 'border-emerald-500/30 bg-emerald-950/15 hover:border-emerald-500/50'
          }`}
        >
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-emerald-300">
            <ShieldCheck className="h-3.5 w-3.5" /> Quantum-Safe
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-emerald-200">{summary?.quantum_safe_count ?? 0}</div>
          <div className="mt-0.5 text-[10px] text-emerald-300/75">ML-DSA / ML-KEM / PQC-ready libs</div>
        </button>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-cyan-300">
            <Cpu className="h-3.5 w-3.5" /> Crypto Libraries
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-white">
            {summary?.crypto_libraries_count ?? cryptoLibraries.length}
          </div>
          <div className="mt-0.5 text-[10px] text-slate-400">
            {cryptoLibraries.filter((l) => l.loaded_in_memory).length} confirmed loaded in memory
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <div
          className={`flex items-center justify-between rounded-xl border px-4 py-3 ${
            hybridPqcCount > 0 ? 'border-teal-500/40 bg-teal-950/20' : 'border-slate-800 bg-slate-900/60'
          }`}
        >
          <div>
            <div className="text-[11px] font-medium text-teal-300">Hybrid PQC</div>
            <div className="text-[10px] text-slate-400">Endpoints negotiating ML-KEM hybrid TLS</div>
          </div>
          <div className="font-mono text-xl font-bold text-teal-200">{hybridPqcCount}</div>
        </div>

        <div
          className={`flex items-center justify-between rounded-xl border px-4 py-3 ${
            legacyFallbackCount > 0 ? 'border-rose-500/40 bg-rose-950/20' : 'border-slate-800 bg-slate-900/60'
          }`}
        >
          <div>
            <div className="text-[11px] font-medium text-rose-300">Legacy Fallback</div>
            <div className="text-[10px] text-slate-400">TLS 1.0/1.1 protocol downgrade accepted</div>
          </div>
          <div className="font-mono text-xl font-bold text-rose-200">{legacyFallbackCount}</div>
        </div>

        <div
          className={`flex items-center justify-between rounded-xl border px-4 py-3 ${
            unverifiedChainCount > 0 ? 'border-amber-500/40 bg-amber-950/20' : 'border-slate-800 bg-slate-900/60'
          }`}
        >
          <div>
            <div className="text-[11px] font-medium text-amber-300">Unverified Chains</div>
            <div className="text-[10px] text-slate-400">X.509 trust chain verification failures</div>
          </div>
          <div className="font-mono text-xl font-bold text-amber-200">{unverifiedChainCount}</div>
        </div>
      </div>
    </>
  );
}
