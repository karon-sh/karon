import type { ComponentView, VulnerabilitySummary } from '../../../lib';
import { KEVBadge, LicenseRiskBadge, SeverityBadge, StaticallyImportedBadge } from '../../../components/ui';

export function AppVulnerabilitiesTab({ vulnerabilities }: { vulnerabilities: VulnerabilitySummary[] }) {
  return (
    <div className="space-y-3">
      {vulnerabilities.map((v) => (
        <div key={v.id} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2.5">
              <SeverityBadge severity={v.severity} score={v.cvss_score} />
              {v.is_kev && <KEVBadge />}
              {v.confirmed_loaded && (
                <span className="inline-flex items-center rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-300">
                  CONFIRMED LOADED
                </span>
              )}
              {v.statically_imported && <StaticallyImportedBadge />}
              <span className="font-mono text-sm font-bold text-white">{v.id}</span>
              {v.aliases && v.aliases.length > 0 && (
                <span className="font-mono text-xs text-slate-500">({v.aliases.join(', ')})</span>
              )}
            </div>
            <span className="text-xs text-slate-500">Source: {v.source}</span>
          </div>
          <p className="mt-2 text-sm text-slate-300">{v.summary}</p>
          <div className="mt-3 space-y-1.5">
            {(v.blast_radius || []).map((t, idx) => (
              <div
                key={idx}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-950/70 px-3 py-2 font-mono text-xs"
              >
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-rose-300">{t.package_name}</span>
                  <span className="text-slate-400">@{t.installed_version}</span>
                  {t.loaded_in_memory && (
                    <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-1 py-0.5 text-[9px] font-semibold text-emerald-300">
                      IN MEMORY
                    </span>
                  )}
                  {t.statically_imported && <StaticallyImportedBadge compact />}
                  {t.fixed_version && <span className="ml-1 text-emerald-400">→ fix: {t.fixed_version}</span>}
                </div>
                <div className="text-slate-400">
                  {t.hostname} {t.source_dir ? `· ${t.source_dir}` : ''}
                </div>
              </div>
            ))}
          </div>
        </div>
      ))}
      {vulnerabilities.length === 0 && (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/15 p-8 text-center text-sm text-emerald-300">
          No known CVEs matched for this application&apos;s current SBOM.
        </div>
      )}
    </div>
  );
}

export function AppComponentsTab({ components }: { components: ComponentView[] }) {
  return (
    <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60">
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 uppercase text-slate-400">
            <tr>
              <th className="px-4 py-3">Component</th>
              <th className="px-4 py-3">Version</th>
              <th className="px-4 py-3">Ecosystem</th>
              <th className="px-4 py-3">License</th>
              <th className="px-4 py-3">Source Folder</th>
              <th className="px-4 py-3">Scanner</th>
              <th className="px-4 py-3">CVEs</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {components.map((c) => (
              <tr key={c.id} className="hover:bg-slate-800/30">
                <td className="px-4 py-2.5 font-mono text-slate-100">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span>{c.name}</span>
                    {c.loaded_in_memory && (
                      <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 text-[9px] font-semibold text-emerald-300">
                        LOADED
                      </span>
                    )}
                    {c.statically_imported && <StaticallyImportedBadge compact />}
                  </div>
                </td>
                <td className="px-4 py-2.5 font-mono text-slate-300">{c.version}</td>
                <td className="px-4 py-2.5 text-slate-400">{c.ecosystem || c.type}</td>
                <td className="px-4 py-2.5">
                  <LicenseRiskBadge license={c.license} risk={c.license_risk} />
                </td>
                <td className="px-4 py-2.5 font-mono text-slate-400">{c.source_dir || '—'}</td>
                <td className="px-4 py-2.5 font-mono text-slate-500">{c.scanner || '—'}</td>
                <td className="px-4 py-2.5">
                  {c.vuln_count > 0 ? (
                    <SeverityBadge severity={c.max_severity} />
                  ) : (
                    <span className="text-emerald-400/80">0</span>
                  )}
                </td>
              </tr>
            ))}
            {components.length === 0 && (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                  No SBOM components reported for this application yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
