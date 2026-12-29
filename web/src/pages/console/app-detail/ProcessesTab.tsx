import { ExternalLink, FolderOpen, GitBranch, Package } from 'lucide-react';
import type { ProcessView } from '../../../lib';
import { PlatformBadge, ReachabilityBadge, RuntimeBadge } from '../../../components/ui';

function ProcessProvenance({ p }: { p: ProcessView }) {
  if (!p.git_repo && !p.git_commit && !p.image_ref) return null;
  const isHttpRepo = Boolean(p.git_repo && p.git_repo.startsWith('http'));
  return (
    <div className="border-t border-slate-800/80 pt-2.5 md:col-span-2">
      <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-emerald-400">
        <GitBranch className="h-3.5 w-3.5" /> Code-to-Prod Provenance
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {p.git_repo && (
          <a
            href={isHttpRepo ? p.git_repo : undefined}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-200 hover:bg-emerald-500/20"
          >
            {p.git_repo}
            {isHttpRepo && <ExternalLink className="h-3 w-3" />}
          </a>
        )}
        {p.git_commit && (
          <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
            commit {p.git_commit.slice(0, 12)}
          </span>
        )}
        {p.image_ref && (
          <span className="inline-flex items-center gap-1 rounded border border-indigo-500/30 bg-indigo-500/10 px-2 py-0.5 font-mono text-[11px] text-indigo-200">
            <Package className="h-3 w-3" /> {p.image_ref}
          </span>
        )}
      </div>
    </div>
  );
}

export function AppProcessesTab({ processes }: { processes: ProcessView[] }) {
  return (
    <div className="space-y-3">
      {processes.map((p) => (
        <div key={p.id} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <RuntimeBadge label={`${p.runtime} ${p.runtime_version}`.trim()} />
              {p.framework && (
                <span className="rounded border border-indigo-500/30 bg-indigo-500/10 px-2 py-0.5 text-xs text-indigo-200">
                  {p.framework}
                </span>
              )}
              <span className="font-mono text-xs text-slate-400">PID {p.pid}</span>
              <span className="text-xs text-slate-500">on</span>
              <span className="font-mono text-xs text-slate-200">{p.hostname}</span>
              <PlatformBadge platform={p.platform} />
              {p.exposure && <ReachabilityBadge reachability={p.exposure} />}
            </div>
            <div className="flex items-center gap-3 text-xs text-slate-400">
              {p.listening_ports && p.listening_ports.length > 0 && (
                <span className="font-mono text-emerald-300">Ports: {p.listening_ports.join(', ')}</span>
              )}
              <span>{(p.memory_rss_mb ?? 0).toFixed(0)} MB RSS</span>
            </div>
          </div>

          <div className="mt-3 grid grid-cols-1 gap-2 rounded-lg bg-slate-950/70 p-3 text-xs md:grid-cols-2">
            <div>
              <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-amber-400">
                <FolderOpen className="h-3.5 w-3.5" /> Served Folder
              </div>
              <div className="mt-1 break-all font-mono text-slate-100">{p.served_dir || p.cwd || '—'}</div>
            </div>
            <div>
              <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">
                Entrypoint / Runtime Detail
              </div>
              <div className="mt-1 break-all font-mono text-slate-200">
                {p.entrypoint || p.name}
                {p.runtime_detail ? ` · ${p.runtime_detail}` : ''}
              </div>
            </div>
            <div className="md:col-span-2">
              <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">Command Line</div>
              <div className="mt-1 break-all font-mono text-[11px] text-slate-400">{p.cmdline}</div>
            </div>
            <ProcessProvenance p={p} />
          </div>
        </div>
      ))}
      {processes.length === 0 && (
        <p className="py-8 text-center text-sm text-slate-500">No active processes reported for this app.</p>
      )}
    </div>
  );
}
