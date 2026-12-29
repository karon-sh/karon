import { useState } from 'react';
import { Download, Upload, WifiOff } from 'lucide-react';
import { api } from '../../../lib';
import type { IntelBundleImportResponse, IntelBundleStatusResponse } from '../../../lib';

function formatImportSuccess(rec: IntelBundleImportResponse): string {
  const shaPrefix = rec.payload_sha256 ? `${rec.payload_sha256.slice(0, 12)}…` : '';
  const verifiedSuffix = rec.signature_verified ? ' · Ed25519 verified' : '';
  const c = rec.counts;
  return `Imported bundle ${shaPrefix} (${c?.osv_advisories ?? 0} OSV, ${c?.kev_entries ?? 0} KEV, ${
    c?.epss_scores ?? 0
  } EPSS, ${c?.eol_products ?? 0} EOL)${verifiedSuffix}.`;
}

function resolveModeBadge(intelStatus: IntelBundleStatusResponse | null): { cls: string; label: string } {
  if (!intelStatus) {
    return { cls: 'border-slate-700 bg-slate-900 text-slate-400', label: 'ONLINE INTEL' };
  }
  if (intelStatus.offline_mode) {
    return { cls: 'border-amber-500/50 bg-amber-500/20 font-bold text-amber-200', label: 'OFFLINE AIR-GAP MODE' };
  }
  return { cls: 'border-emerald-500/40 bg-emerald-500/15 font-bold text-emerald-200', label: 'ONLINE INTEL' };
}

function IntelCountsGrid({ counts }: { counts?: IntelBundleStatusResponse['intel_counts'] }) {
  return (
    <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
      <div className="rounded-lg border border-slate-800 bg-slate-950/75 px-3 py-2.5">
        <div className="text-[10px] uppercase text-slate-400">OSV Advisories</div>
        <div className="mt-0.5 font-mono text-lg font-bold text-white">{counts?.osv_advisories ?? 0}</div>
      </div>
      <div className="rounded-lg border border-slate-800 bg-slate-950/75 px-3 py-2.5">
        <div className="text-[10px] uppercase text-slate-400">CISA KEV Entries</div>
        <div className="mt-0.5 font-mono text-lg font-bold text-rose-200">{counts?.kev_entries ?? 0}</div>
      </div>
      <div className="rounded-lg border border-slate-800 bg-slate-950/75 px-3 py-2.5">
        <div className="text-[10px] uppercase text-slate-400">EPSS Scores</div>
        <div className="mt-0.5 font-mono text-lg font-bold text-amber-200">{counts?.epss_scores ?? 0}</div>
      </div>
      <div className="rounded-lg border border-slate-800 bg-slate-950/75 px-3 py-2.5">
        <div className="text-[10px] uppercase text-slate-400">EOL Products</div>
        <div className="mt-0.5 font-mono text-lg font-bold text-cyan-200">{counts?.eol_products ?? 0}</div>
      </div>
    </div>
  );
}

function LatestImportBanner({ latest }: { latest: NonNullable<IntelBundleStatusResponse['latest_import']> }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-3.5 py-2.5 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-semibold text-slate-200">Latest Import:</span>
        <span className="font-mono text-[11px] text-emerald-300">SHA-256 {latest.payload_sha256.slice(0, 16)}…</span>
        {latest.signature_verified && (
          <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-200">
            Signature Verified
          </span>
        )}
      </div>
      <div className="font-mono text-[11px] text-slate-400">
        {latest.imported_at} · actor: {latest.actor}
      </div>
    </div>
  );
}

interface Props {
  intelStatus: IntelBundleStatusResponse | null;
  canAdmin: boolean;
  onStatusUpdated: (status: IntelBundleStatusResponse) => void;
  onRefreshAudit: () => void;
}

export function IntelBundlePanel({ intelStatus, canAdmin, onStatusUpdated, onRefreshAudit }: Props) {
  const [intelFile, setIntelFile] = useState<File | null>(null);
  const [intelImporting, setIntelImporting] = useState(false);
  const [intelMsg, setIntelMsg] = useState('');
  const [intelErr, setIntelErr] = useState('');

  const handleImportIntelBundle = async () => {
    if (!canAdmin || !intelFile) return;
    setIntelImporting(true);
    setIntelMsg('');
    setIntelErr('');
    try {
      const rec = await api.importIntelBundle(intelFile);
      setIntelMsg(formatImportSuccess(rec));
      setIntelFile(null);
      const fresh = await api.getIntelBundleStatus().catch(() => null);
      if (fresh && typeof fresh === 'object' && 'intel_counts' in fresh) {
        onStatusUpdated(fresh);
      }
      onRefreshAudit();
    } catch (e) {
      setIntelErr(String(e));
    } finally {
      setIntelImporting(false);
    }
  };

  const badge = resolveModeBadge(intelStatus);

  return (
    <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <WifiOff className="h-4 w-4 text-amber-400" />
          <h3 className="text-sm font-bold text-white">Air-Gapped Offline Threat Intel</h3>
          <span className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${badge.cls}`}>
            {badge.label}
          </span>
          {intelStatus?.verify_key_configured && (
            <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-200">
              Ed25519 Signature Required
            </span>
          )}
        </div>

        {canAdmin && (
          <a
            href={api.getIntelBundleExportUrl()}
            download="karon-intel-bundle.json.gz"
            className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-600/20 px-3 py-1.5 text-xs font-semibold text-indigo-200 transition hover:bg-indigo-600/30"
          >
            <Download className="h-3.5 w-3.5" /> Export Intel Bundle (.json.gz)
          </a>
        )}
      </div>

      <p className="text-xs text-slate-400">
        Transfer Ed25519-signed OSV, CISA KEV, FIRST.org EPSS, and endoflife.date catalogs across air-gapped enclaves
        with zero outbound internet egress (<code className="text-slate-300">--offline --intel-verify-pubkey</code>).
      </p>

      <IntelCountsGrid counts={intelStatus?.intel_counts} />

      {intelStatus?.latest_import && <LatestImportBanner latest={intelStatus.latest_import} />}

      {canAdmin ? (
        <div className="flex flex-wrap items-center gap-2.5">
          <input
            type="file"
            aria-label="Upload signed intel bundle"
            accept=".gz,.json,application/gzip,application/json"
            onChange={(e) => setIntelFile(e.target.files?.[0] || null)}
            className="text-xs text-slate-300 file:mr-3 file:rounded-lg file:border file:border-slate-700 file:bg-slate-900 file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-slate-200 hover:file:bg-slate-800"
          />
          <button
            onClick={handleImportIntelBundle}
            disabled={!intelFile || intelImporting}
            className="inline-flex items-center gap-1.5 rounded-lg bg-amber-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-amber-500 disabled:cursor-not-allowed disabled:opacity-45"
          >
            <Upload className="h-3.5 w-3.5" />
            {intelImporting ? 'Importing Bundle...' : 'Import Intel Bundle'}
          </button>
        </div>
      ) : (
        <div className="rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs text-slate-400">
          Admin RBAC role required to export or import signed offline threat intelligence bundles.
        </div>
      )}

      {intelMsg && <p className="text-xs text-emerald-300">{intelMsg}</p>}
      {intelErr && <p className="text-xs text-rose-300">{intelErr}</p>}
    </div>
  );
}
