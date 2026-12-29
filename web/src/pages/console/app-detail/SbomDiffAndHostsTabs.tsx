import type { HostSummary, SBOMDiffResponse, TLSCertView } from '../../../lib';
import { CertStatusBadge, PlatformBadge } from '../../../components/ui';

export function AppSbomDiffTab({
  sbomDiff,
  loading,
  error,
}: {
  sbomDiff: SBOMDiffResponse | null;
  loading: boolean;
  error: string;
}) {
  return (
    <div className="space-y-4">
      {loading && <div className="py-10 text-center text-sm text-slate-400">Comparing latest SBOM snapshots...</div>}
      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/25 p-4 text-xs text-rose-200">
          Failed to load SBOM drift diff: {error}
        </div>
      )}
      {sbomDiff && !loading && (
        <>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/15 p-3.5">
              <div className="text-[11px] uppercase tracking-wider text-emerald-300">Added</div>
              <div className="mt-1 text-2xl font-bold text-white">+{sbomDiff.added_count}</div>
            </div>
            <div className="rounded-xl border border-amber-500/30 bg-amber-950/15 p-3.5">
              <div className="text-[11px] uppercase tracking-wider text-amber-300">Version Bumps</div>
              <div className="mt-1 text-2xl font-bold text-white">{sbomDiff.upgraded_count}</div>
            </div>
            <div className="rounded-xl border border-rose-500/30 bg-rose-950/15 p-3.5">
              <div className="text-[11px] uppercase tracking-wider text-rose-300">Removed</div>
              <div className="mt-1 text-2xl font-bold text-white">-{sbomDiff.removed_count}</div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3.5">
              <div className="text-[11px] uppercase tracking-wider text-slate-400">Unchanged</div>
              <div className="mt-1 text-2xl font-bold text-white">{sbomDiff.unchanged_count}</div>
            </div>
          </div>

          {!sbomDiff.has_previous ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-center text-xs text-slate-400">
              Only one distinct SBOM sweep has been recorded so far ({sbomDiff.unchanged_count} components). Once a
              deployment changes any dependency, side-by-side SBOM drift will appear here automatically.
            </div>
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-4 py-2 text-xs text-slate-400">
                <span>
                  Comparing Sweep <strong className="font-mono text-slate-200">#{sbomDiff.from_snapshot_id}</strong> (
                  {sbomDiff.from_collected_at?.slice(0, 19).replace('T', ' ')})
                  {' → '}
                  <strong className="font-mono text-slate-200">#{sbomDiff.to_snapshot_id}</strong> (
                  {sbomDiff.to_collected_at?.slice(0, 19).replace('T', ' ')})
                </span>
              </div>

              {(sbomDiff.upgraded || []).length > 0 && (
                <div className="rounded-xl border border-amber-500/30 bg-slate-900/60 p-4">
                  <h4 className="mb-2.5 text-xs font-semibold uppercase tracking-wider text-amber-300">
                    Version Changes ({sbomDiff.upgraded.length})
                  </h4>
                  <div className="space-y-1.5 font-mono text-xs">
                    {sbomDiff.upgraded.map((u, idx) => (
                      <div
                        key={idx}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-950/70 px-3 py-2"
                      >
                        <span className="text-slate-100">
                          {u.name} <span className="text-slate-500">({u.ecosystem})</span>
                        </span>
                        <span>
                          <span className="text-rose-300 line-through">{u.old_version}</span>
                          <span className="mx-2 text-slate-500">→</span>
                          <span className="font-semibold text-emerald-300">{u.new_version}</span>
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {(sbomDiff.added || []).length > 0 && (
                <div className="rounded-xl border border-emerald-500/30 bg-slate-900/60 p-4">
                  <h4 className="mb-2.5 text-xs font-semibold uppercase tracking-wider text-emerald-300">
                    Added Dependencies ({sbomDiff.added.length})
                  </h4>
                  <div className="space-y-1.5 font-mono text-xs">
                    {sbomDiff.added.map((a, idx) => (
                      <div
                        key={idx}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-emerald-950/20 px-3 py-2"
                      >
                        <span className="text-emerald-200">
                          + {a.name}@{a.version}
                        </span>
                        <span className="text-slate-400">{a.ecosystem}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {(sbomDiff.removed || []).length > 0 && (
                <div className="rounded-xl border border-rose-500/30 bg-slate-900/60 p-4">
                  <h4 className="mb-2.5 text-xs font-semibold uppercase tracking-wider text-rose-300">
                    Removed Dependencies ({sbomDiff.removed.length})
                  </h4>
                  <div className="space-y-1.5 font-mono text-xs">
                    {sbomDiff.removed.map((r, idx) => (
                      <div
                        key={idx}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-rose-950/20 px-3 py-2"
                      >
                        <span className="text-rose-200">
                          - {r.name}@{r.version}
                        </span>
                        <span className="text-slate-400">{r.ecosystem}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
}

function formatHostHardware(h: HostSummary): string {
  const cpus = h.cpus ?? 0;
  const mem = h.memory_mb ?? 0;
  return cpus > 0 || mem > 0 ? `${cpus} vCPU · ${(mem / 1024).toFixed(1)} GB RAM` : 'Serverless (managed)';
}

export function AppHostsTab({ hosts, tlsCerts }: { hosts: HostSummary[]; tlsCerts: TLSCertView[] }) {
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {hosts.map((h) => (
          <div key={h.id} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-xs">
            <div className="flex items-center justify-between">
              <span className="font-mono text-sm font-semibold text-white">{h.hostname}</span>
              <PlatformBadge platform={h.platform} />
            </div>
            <div className="mt-2 space-y-1 text-slate-400">
              <div>
                OS:{' '}
                <span className="text-slate-200">
                  {h.os_name} {h.os_version}
                </span>
              </div>
              <div>
                Kernel: <span className="font-mono text-slate-300">{h.kernel_version || '—'}</span> ({h.arch})
              </div>
              <div>
                Hardware: <span className="text-slate-300">{formatHostHardware(h)}</span>
              </div>
              {h.k8s_namespace && (
                <div>
                  Kubernetes:{' '}
                  <span className="font-mono text-sky-300">
                    {h.k8s_namespace}/{h.k8s_pod}
                  </span>
                </div>
              )}
            </div>
          </div>
        ))}
      </div>

      {tlsCerts.length > 0 && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <h4 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
            Discovered TLS Certificates ({tlsCerts.length})
          </h4>
          <div className="space-y-2">
            {tlsCerts.map((cert) => (
              <div
                key={cert.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-950/70 px-3 py-2 text-xs"
              >
                <div>
                  <span className="font-mono font-semibold text-white">{cert.subject_cn}</span>
                  <span className="ml-2 font-mono text-slate-400">
                    {cert.hostname}
                    {cert.port > 0 ? `:${cert.port}` : ''} ({cert.source})
                  </span>
                  <div className="text-[11px] text-slate-500">
                    Issuer: {cert.issuer} · {cert.signature_algo}
                    {cert.weak_algo ? ' (WEAK)' : ''} · Expires {cert.not_after ? cert.not_after.slice(0, 10) : '—'}
                  </div>
                </div>
                <CertStatusBadge status={cert.status} days={cert.days_until_expiry} />
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
