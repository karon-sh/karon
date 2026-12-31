import { useCallback, useEffect, useMemo, useState } from 'react';
import { Lock, RefreshCw } from 'lucide-react';
import { api } from '../../lib';
import type { CBOMReport } from '../../lib';
import { CbomHeroBanner, type CbomStatusFilter } from './cbom/CbomHeroBanner';
import { CbomEO14412Banner } from './cbom/CbomEO14412Banner';
import { CbomAnalyticsGrid } from './cbom/CbomAnalyticsGrid';
import { CbomCertsTable, CbomLibrariesTable } from './cbom/CbomTables';
import { CbomProtocolTable } from './cbom/CbomProtocolTable';
import {
  filterCerts,
  filterLibs,
  filterProtocolFindings,
  type EO14412Filter,
} from './cbom/cbomFilters';

interface Props {
  onSelectApp?: (appId: string) => void;
}

const FILTER_TABS: readonly { id: CbomStatusFilter; label: string }[] = [
  { id: 'all', label: 'All Assets' },
  { id: 'weak_classic', label: 'Weak Classic' },
  { id: 'quantum_vulnerable', label: 'Quantum-Vulnerable' },
  { id: 'quantum_safe', label: 'Quantum-Safe' },
];

const EO14412_FILTER_PILLS: readonly { id: EO14412Filter; label: string }[] = [
  { id: 'all', label: 'All' },
  { id: 'tier1_immediate', label: 'EO 14412 Tier 1 (Immediate)' },
  { id: 'tier2_accelerated', label: 'EO 14412 Tier 2 (P-256 / Ed25519)' },
  { id: 'ec_pairing', label: 'EC Pairing Libs' },
];

export function CBOMPage({ onSelectApp }: Props) {
  const [report, setReport] = useState<CBOMReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [statusFilter, setStatusFilter] = useState<CbomStatusFilter>('all');
  const [eoFilter, setEOFilter] = useState<EO14412Filter>('all');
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

  const algorithms = report?.algorithms || [];
  const certificates = report?.certificates || [];
  const cryptoLibraries = report?.crypto_libraries || [];
  const protocolFindings = report?.protocol_findings || [];
  const migrations = report?.priority_migrations || [];
  const normalizedQuery = query.trim().toLowerCase();

  const maxAlgoCount = useMemo(
    () => algorithms.reduce((acc, item) => Math.max(acc, item.count || 0), 1),
    [algorithms]
  );
  const filteredCerts = useMemo(
    () => filterCerts(certificates, statusFilter, eoFilter, normalizedQuery),
    [certificates, statusFilter, eoFilter, normalizedQuery]
  );
  const filteredLibs = useMemo(
    () => filterLibs(cryptoLibraries, statusFilter, eoFilter, normalizedQuery),
    [cryptoLibraries, statusFilter, eoFilter, normalizedQuery]
  );
  const filteredProtocolFindings = useMemo(
    () => filterProtocolFindings(protocolFindings, statusFilter, eoFilter, normalizedQuery),
    [protocolFindings, statusFilter, eoFilter, normalizedQuery]
  );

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

  const totalAssets = report.summary?.total_crypto_assets ?? 0;
  const isEmpty =
    totalAssets === 0 &&
    certificates.length === 0 &&
    cryptoLibraries.length === 0 &&
    protocolFindings.length === 0;
  const hasEO14412 = Boolean(report.eo14412_summary) || protocolFindings.length > 0;

  return (
    <div className="space-y-6">
      <CbomHeroBanner report={report} statusFilter={statusFilter} onStatusFilterChange={setStatusFilter} />
      <CbomEO14412Banner summary={report.eo14412_summary} eoFilter={eoFilter} onEOFilterChange={setEOFilter} />

      {isEmpty ? (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-10 text-center">
          <Lock className="mx-auto h-8 w-8 text-slate-600" />
          <h3 className="mt-3 text-sm font-semibold text-white">No cryptographic assets discovered yet</h3>
          <p className="mt-1 text-xs text-slate-400">
            Once Karon agents scan TLS certificates, listening ports, or SBOM cryptographic libraries, your CycloneDX 1.6
            CBOM and PQC readiness score will populate here automatically.
          </p>
        </div>
      ) : (
        <>
          <CbomAnalyticsGrid
            algorithms={algorithms}
            maxAlgoCount={maxAlgoCount}
            migrations={migrations}
            onSelectApp={onSelectApp}
          />

          <div className="space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-1.5">
                {FILTER_TABS.map((f) => (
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
                placeholder="Filter certs & crypto libraries (RSA, OpenSSL, TLS 1.2, SSH, host...)"
                className="w-full max-w-sm rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
              />
            </div>

            {hasEO14412 && (
              <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="EO 14412 Triage Filter">
                <span className="mr-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  EO 14412 Triage:
                </span>
                {EO14412_FILTER_PILLS.map((pill) => (
                  <button
                    key={pill.id}
                    type="button"
                    onClick={() => setEOFilter(pill.id)}
                    aria-pressed={eoFilter === pill.id}
                    className={`rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                      eoFilter === pill.id
                        ? 'bg-rose-600 text-white'
                        : 'border border-slate-800 bg-slate-900/90 text-slate-300 hover:bg-slate-800'
                    }`}
                  >
                    {pill.label}
                  </button>
                ))}
              </div>
            )}
          </div>

          <CbomProtocolTable
            findings={filteredProtocolFindings}
            totalCount={protocolFindings.length}
            onSelectApp={onSelectApp}
          />
          <CbomCertsTable certs={filteredCerts} onSelectApp={onSelectApp} />
          <CbomLibrariesTable libs={filteredLibs} onSelectApp={onSelectApp} />
        </>
      )}
    </div>
  );
}
