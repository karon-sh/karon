import { Cpu, Globe } from 'lucide-react';
import type { AIExternalEgressView, AILocalModelView } from '../../../lib';
import { EnvBadge, PlatformBadge, ReachabilityBadge, SeverityBadge } from '../../../components/ui';

export function LocalModelsPanel({
  items,
  onSelectApp,
}: {
  items: AILocalModelView[];
  onSelectApp?: (appId: string) => void;
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60">
      <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
        <div className="flex items-center gap-2">
          <Cpu className="h-4 w-4 text-lime-400" />
          <h3 className="text-sm font-semibold text-white">
            Local AI Inference Servers, Vector DBs &amp; ML-BOM Models ({items.length})
          </h3>
        </div>
        <span className="text-xs text-slate-400">GGUF, SafeTensors, ONNX &amp; unsafe pickle flags</span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 uppercase text-slate-400">
            <tr>
              <th className="px-4 py-2.5">Kind &amp; Risk</th>
              <th className="px-4 py-2.5">Application &amp; Host</th>
              <th className="px-4 py-2.5">Runtime / Model</th>
              <th className="px-4 py-2.5">Exposure &amp; Ports</th>
              <th className="px-4 py-2.5">Details</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {items.map((m, idx) => (
              <tr key={`${m.app_id}-${m.host_id}-${m.model_name || m.runtime}-${idx}`} className="hover:bg-slate-800/30">
                <td className="px-4 py-2.5">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <SeverityBadge severity={m.risk_level} />
                    <span className="rounded border border-slate-700 bg-slate-950/70 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-300">
                      {m.kind}
                    </span>
                  </div>
                </td>
                <td className="px-4 py-2.5">
                  <div className="flex flex-wrap items-center gap-1.5">
                    {onSelectApp && m.app_id ? (
                      <button
                        onClick={() => onSelectApp(m.app_id)}
                        className="font-semibold text-indigo-300 hover:underline"
                      >
                        {m.app_name}
                      </button>
                    ) : (
                      <span className="font-semibold text-white">{m.app_name}</span>
                    )}
                    <EnvBadge env={m.environment} />
                  </div>
                  <div className="mt-0.5 flex items-center gap-1.5 font-mono text-[10px] text-slate-500">
                    <span>{m.hostname || '—'}</span>
                    {m.platform && <PlatformBadge platform={m.platform} />}
                  </div>
                </td>
                <td className="px-4 py-2.5 font-mono text-slate-200">
                  <div>{m.model_name || `${m.runtime || ''} ${m.runtime_version || ''}`.trim() || '—'}</div>
                  <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10px]">
                    {m.model_format && <span className="text-slate-400">{m.model_format}</span>}
                    {m.serving_now === true && (
                      <span
                        title="Model weights verified actively loaded in GPU VRAM at runtime"
                        className="rounded border border-emerald-400/50 bg-emerald-500/20 px-1.5 py-0.5 font-bold uppercase text-emerald-200"
                      >
                        SERVING NOW (VRAM)
                      </span>
                    )}
                    {m.unsafe_format && (
                      <span className="rounded border border-rose-500/50 bg-rose-500/20 px-1.5 py-0.5 font-bold uppercase text-rose-200">
                        Unsafe Pickle Format
                      </span>
                    )}
                  </div>
                </td>
                <td className="px-4 py-2.5">
                  <ReachabilityBadge reachability={m.exposure} />
                  {(m.listening_ports || []).length > 0 && (
                    <div className="mt-1 font-mono text-[10px] text-slate-400">
                      ports: {(m.listening_ports || []).join(', ')}
                    </div>
                  )}
                </td>
                <td className="px-4 py-2.5 text-slate-300">{m.detail || '—'}</td>
              </tr>
            ))}
            {items.length === 0 && (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                  No local inference servers or ML-BOM models matched your filter.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function ExternalEgressPanel({
  items,
  onSelectApp,
}: {
  items: AIExternalEgressView[];
  onSelectApp?: (appId: string) => void;
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60">
      <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
        <div className="flex items-center gap-2">
          <Globe className="h-4 w-4 text-rose-400" />
          <h3 className="text-sm font-semibold text-white">Observed External LLM API Egress ({items.length})</h3>
        </div>
        <span className="text-xs text-slate-400">Live outbound TCP connections to AI provider APIs</span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 uppercase text-slate-400">
            <tr>
              <th className="px-4 py-2.5">Source Application</th>
              <th className="px-4 py-2.5">Source Host</th>
              <th className="px-4 py-2.5">AI Provider</th>
              <th className="px-4 py-2.5">Target Endpoint</th>
              <th className="px-4 py-2.5">Protocol</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {items.map((e, idx) => (
              <tr key={`${e.source_app_id}-${e.target_host}-${e.target_port}-${idx}`} className="hover:bg-slate-800/30">
                <td className="px-4 py-2.5">
                  <div className="flex flex-wrap items-center gap-1.5">
                    {onSelectApp && e.source_app_id ? (
                      <button
                        onClick={() => onSelectApp(e.source_app_id)}
                        className="font-semibold text-indigo-300 hover:underline"
                      >
                        {e.source_app_name}
                      </button>
                    ) : (
                      <span className="font-semibold text-white">{e.source_app_name}</span>
                    )}
                    <EnvBadge env={e.environment} />
                  </div>
                  {e.team && <div className="text-[10px] text-slate-500">team: {e.team}</div>}
                </td>
                <td className="px-4 py-2.5 font-mono text-slate-300">{e.source_hostname || '—'}</td>
                <td className="px-4 py-2.5">
                  <span className="rounded border border-fuchsia-500/40 bg-fuchsia-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-fuchsia-200">
                    {e.provider}
                  </span>
                </td>
                <td className="px-4 py-2.5 font-mono text-slate-200">
                  {e.target_host}:{e.target_port}
                  {e.target_ip && <div className="text-[10px] text-slate-500">{e.target_ip}</div>}
                </td>
                <td className="px-4 py-2.5 font-mono uppercase text-slate-300">{e.protocol || 'https'}</td>
              </tr>
            ))}
            {items.length === 0 && (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                  No outbound LLM API egress connections matched your filter.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
