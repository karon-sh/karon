import { AlertTriangle, Database, PlugZap, Sparkles } from 'lucide-react';
import type { AIMCPServerView, AISaaSLLMWorkload } from '../../../lib';
import { EnvBadge, ReachabilityBadge, ShadowBadge } from '../../../components/ui';

function HardeningBadge({ status }: { status?: string }) {
  const s = (status || 'HARDENED').toUpperCase();
  if (s === 'CRITICAL') {
    return (
      <span className="inline-flex items-center rounded border border-rose-500/50 bg-rose-500/20 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-rose-200">
        CRITICAL
      </span>
    );
  }
  if (s === 'HIGH') {
    return (
      <span className="inline-flex items-center rounded border border-orange-500/45 bg-orange-500/20 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-orange-200">
        HIGH RISK
      </span>
    );
  }
  return (
    <span className="inline-flex items-center rounded border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-emerald-300">
      HARDENED
    </span>
  );
}

function formatMcpMeta(srv: AIMCPServerView): string {
  const parts = [srv.hostname || 'SBOM-only'];
  if (srv.user) parts.push(`user: ${srv.user}`);
  if ((srv.listening_ports || []).length > 0) parts.push(`ports: ${(srv.listening_ports || []).join(', ')}`);
  return parts.join(' · ');
}

export function McpServersPanel({
  items,
  onSelectApp,
}: {
  items: AIMCPServerView[];
  onSelectApp?: (appId: string) => void;
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60">
      <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
        <div className="flex items-center gap-2">
          <PlugZap className="h-4 w-4 text-cyan-400" />
          <h3 className="text-sm font-semibold text-white">MCP Servers &amp; Hardening ({items.length})</h3>
        </div>
        <span className="text-xs text-slate-400">Live MCP processes &amp; SBOM SDK detection</span>
      </div>
      <div className="divide-y divide-slate-800/70">
        {items.length === 0 ? (
          <div className="px-5 py-8 text-center text-xs text-slate-500">No MCP servers matched your filter.</div>
        ) : (
          items.map((srv, idx) => {
            const runtimeLine = [srv.framework, srv.runtime, srv.process_name].filter(Boolean).join(' · ');
            return (
              <div key={`${srv.app_id}-${srv.host_id || 'sbom'}-${idx}`} className="space-y-2 px-5 py-4 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <HardeningBadge status={srv.hardening_status} />
                    {onSelectApp && srv.app_id ? (
                      <button
                        onClick={() => onSelectApp(srv.app_id)}
                        className="font-semibold text-indigo-300 hover:underline"
                      >
                        {srv.app_name}
                      </button>
                    ) : (
                      <span className="font-semibold text-white">{srv.app_name}</span>
                    )}
                    <EnvBadge env={srv.environment} />
                    <ReachabilityBadge reachability={srv.exposure} />
                    <span className="rounded border border-slate-700 bg-slate-950/70 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-300">
                      {srv.detection_source}
                    </span>
                  </div>
                  <div className="font-mono text-[11px] text-slate-400">{formatMcpMeta(srv)}</div>
                </div>

                {runtimeLine && <div className="font-mono text-[11px] text-slate-400">{runtimeLine}</div>}

                {(srv.sdk_packages || []).length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {(srv.sdk_packages || []).map((pkg) => (
                      <span
                        key={pkg}
                        className="rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] text-cyan-200"
                      >
                        {pkg}
                      </span>
                    ))}
                  </div>
                )}

                {(srv.issues || []).length > 0 && (
                  <ul className="space-y-1 rounded-lg border border-rose-500/30 bg-rose-950/20 px-3 py-2 text-[11px] text-rose-200">
                    {(srv.issues || []).map((issue, i) => (
                      <li key={i} className="flex items-start gap-1.5">
                        <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" />
                        <span>{issue}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}

export function SaasLlmPanel({
  items,
  onSelectApp,
}: {
  items: AISaaSLLMWorkload[];
  onSelectApp?: (appId: string) => void;
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60">
      <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
        <div className="flex items-center gap-2">
          <Sparkles className="h-4 w-4 text-indigo-400" />
          <h3 className="text-sm font-semibold text-white">SaaS LLM &amp; Agent SDK Workloads ({items.length})</h3>
        </div>
        <span className="text-xs text-slate-400">OpenAI, Anthropic, Bedrock, Vertex, LangChain &amp; CrewAI</span>
      </div>
      <div className="divide-y divide-slate-800/70">
        {items.length === 0 ? (
          <div className="px-5 py-8 text-center text-xs text-slate-500">
            No SaaS LLM SDK workloads matched your filter.
          </div>
        ) : (
          items.map((w) => (
            <div key={w.app_id} className="space-y-2.5 px-5 py-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  {onSelectApp && w.app_id ? (
                    <button
                      onClick={() => onSelectApp(w.app_id)}
                      className="font-semibold text-indigo-300 hover:underline"
                    >
                      {w.app_name}
                    </button>
                  ) : (
                    <span className="font-semibold text-white">{w.app_name}</span>
                  )}
                  <EnvBadge env={w.environment} />
                  <ReachabilityBadge reachability={w.exposure} />
                  {w.is_shadow && <ShadowBadge />}
                  {w.has_external_egress && (
                    <span className="rounded border border-rose-500/45 bg-rose-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-rose-200">
                      Live External Egress
                    </span>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  {(w.providers || []).map((prov) => (
                    <span
                      key={prov}
                      className="rounded border border-indigo-400/40 bg-indigo-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-indigo-200"
                    >
                      {prov}
                    </span>
                  ))}
                </div>
              </div>

              <div className="flex flex-wrap gap-1.5">
                {(w.sdks || []).map((sdk, i) => (
                  <span
                    key={`${sdk.name}-${sdk.version}-${i}`}
                    className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-950/75 px-2 py-0.5 font-mono text-[11px] text-slate-200"
                  >
                    <span>
                      {sdk.name}@{sdk.version}
                    </span>
                    {sdk.loaded_in_memory && (
                      <span className="text-[9px] font-bold uppercase text-emerald-400">· loaded</span>
                    )}
                  </span>
                ))}
              </div>

              {(w.connected_datastores || []).length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-amber-200">
                  <Database className="h-3.5 w-3.5 text-amber-400" />
                  <span>Connected datastores:</span>
                  {(w.connected_datastores || []).map((ds) => (
                    <span
                      key={ds}
                      className="rounded border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px]"
                    >
                      {ds}
                    </span>
                  ))}
                </div>
              )}
            </div>
          ))
        )}
      </div>
    </div>
  );
}
