import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  Cpu,
  Database,
  Globe,
  PlugZap,
  RefreshCw,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import { api } from '../api';
import type { AIRadarReport } from '../types';
import {
  EnvBadge,
  PlatformBadge,
  ReachabilityBadge,
  SeverityBadge,
  ShadowBadge,
} from './Badges';

interface Props {
  onSelectApp?: (appId: string) => void;
}

type RadarTab = 'mcp' | 'saas' | 'local' | 'egress';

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

export function AIRadarPage({ onSelectApp }: Props) {
  const [report, setReport] = useState<AIRadarReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [activeTab, setActiveTab] = useState<RadarTab>('mcp');
  const [query, setQuery] = useState('');

  const load = useCallback(() => {
    setLoading(true);
    setError('');
    api
      .getAIRadar()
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
  const localModels = report?.local_models || [];
  const saasWorkloads = report?.saas_llm_workloads || [];
  const mcpServers = report?.mcp_servers || [];
  const externalEgress = report?.external_llm_egress || [];
  const dataFlowPaths = report?.ai_data_flow_paths || [];

  const q = query.trim().toLowerCase();

  const filteredMCP = useMemo(() => {
    if (!q) return mcpServers;
    return mcpServers.filter((m) =>
      [
        m.app_name,
        m.hostname,
        m.process_name,
        m.framework,
        m.exposure,
        m.hardening_status,
        ...(m.sdk_packages || []),
        ...(m.issues || []),
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase()
        .includes(q)
    );
  }, [mcpServers, q]);

  const filteredSaaS = useMemo(() => {
    if (!q) return saasWorkloads;
    return saasWorkloads.filter((w) =>
      [
        w.app_name,
        w.team,
        w.primary_provider,
        ...(w.providers || []),
        ...(w.sdks || []).map((s) => `${s.name} ${s.provider}`),
        ...(w.connected_datastores || []),
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase()
        .includes(q)
    );
  }, [saasWorkloads, q]);

  const filteredLocal = useMemo(() => {
    if (!q) return localModels;
    return localModels.filter((m) =>
      [
        m.app_name,
        m.hostname,
        m.runtime,
        m.framework,
        m.model_name,
        m.model_format,
        m.kind,
        m.detail,
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase()
        .includes(q)
    );
  }, [localModels, q]);

  const filteredEgress = useMemo(() => {
    if (!q) return externalEgress;
    return externalEgress.filter((e) =>
      [e.source_app_name, e.source_hostname, e.provider, e.target_host, e.target_ip, e.protocol]
        .filter(Boolean)
        .join(' ')
        .toLowerCase()
        .includes(q)
    );
  }, [externalEgress, q]);

  if (loading) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-12 text-center text-sm text-slate-400">
        Scanning production Shadow AI, SaaS LLM egress, ML-BOM &amp; MCP servers...
      </div>
    );
  }

  if (error || !report) {
    return (
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
        <span>Failed to load Shadow AI &amp; MCP Security Radar: {error || 'Unknown error'}</span>
        <button
          onClick={load}
          className="inline-flex items-center gap-1.5 rounded-lg border border-rose-400/40 bg-rose-500/20 px-3 py-1.5 font-semibold text-rose-100 transition hover:bg-rose-500/30"
        >
          <RefreshCw className="h-3.5 w-3.5" /> Retry
        </button>
      </div>
    );
  }

  const totalAIApps = summary?.total_ai_apps ?? 0;
  const localInference = summary?.local_inference_servers ?? 0;
  const mlBomModels = summary?.ml_bom_models ?? 0;
  const saasSDKApps = summary?.saas_llm_sdk_apps ?? saasWorkloads.length;
  const liveMCP = summary?.live_mcp_servers ?? 0;
  const exposedMCP = summary?.exposed_mcp_servers ?? 0;
  const dataFlowRisks = summary?.ai_data_flow_risks ?? dataFlowPaths.length;
  const shadowFindings = summary?.shadow_ai_findings ?? 0;

  const isEmpty =
    totalAIApps === 0 &&
    localModels.length === 0 &&
    saasWorkloads.length === 0 &&
    mcpServers.length === 0 &&
    externalEgress.length === 0 &&
    dataFlowPaths.length === 0;

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="rounded-2xl border border-indigo-500/30 bg-indigo-950/20 p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <Bot className="h-5 w-5 text-indigo-400" />
              <h2 className="text-base font-bold text-white">
                Shadow AI, SaaS LLM Egress &amp; MCP Security Radar
              </h2>
              {shadowFindings > 0 && (
                <span className="rounded-md border border-fuchsia-500/45 bg-fuchsia-500/20 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-fuchsia-200">
                  {shadowFindings} Shadow AI Finding{shadowFindings === 1 ? '' : 's'}
                </span>
              )}
            </div>
            <p className="text-xs text-slate-300">
              Discovers live local LLM servers (Ollama, vLLM, Triton), ML-BOM model weights, SaaS LLM SDKs (OpenAI, Anthropic, Bedrock, Vertex), Model Context Protocol (MCP) tool servers, and Tier-1 DB-to-AI exfiltration paths.
            </p>
          </div>
          <div className="font-mono text-[11px] text-slate-400">
            Generated: {report.generated_at || '—'}
          </div>
        </div>
      </div>

      {/* 6 KPI Cards */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="text-[11px] font-medium text-slate-400">Total AI Apps</div>
          <div className="mt-1 font-mono text-2xl font-bold text-white">{totalAIApps}</div>
          <div className="mt-0.5 text-[10px] text-slate-500">Across local, SaaS &amp; MCP</div>
        </div>

        <button
          onClick={() => setActiveTab('local')}
          className={`rounded-xl border p-4 text-left transition ${
            activeTab === 'local'
              ? 'border-lime-500/50 bg-lime-950/25'
              : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
          }`}
        >
          <div className="text-[11px] font-medium text-lime-300">Local LLMs &amp; ML-BOM</div>
          <div className="mt-1 font-mono text-2xl font-bold text-white">
            {localInference + mlBomModels}
          </div>
          <div className="mt-0.5 text-[10px] text-slate-400">
            {localInference} servers · {mlBomModels} models
          </div>
        </button>

        <button
          onClick={() => setActiveTab('saas')}
          className={`rounded-xl border p-4 text-left transition ${
            activeTab === 'saas'
              ? 'border-indigo-500/50 bg-indigo-950/25'
              : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
          }`}
        >
          <div className="text-[11px] font-medium text-indigo-300">SaaS LLM SDK Apps</div>
          <div className="mt-1 font-mono text-2xl font-bold text-white">{saasSDKApps}</div>
          <div className="mt-0.5 text-[10px] text-slate-400">
            {externalEgress.length} live API egress edge{externalEgress.length === 1 ? '' : 's'}
          </div>
        </button>

        <button
          onClick={() => setActiveTab('mcp')}
          className={`rounded-xl border p-4 text-left transition ${
            activeTab === 'mcp'
              ? 'border-cyan-500/50 bg-cyan-950/25'
              : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
          }`}
        >
          <div className="text-[11px] font-medium text-cyan-300">Live MCP Servers</div>
          <div className="mt-1 font-mono text-2xl font-bold text-white">{liveMCP}</div>
          <div className="mt-0.5 text-[10px] text-slate-400">
            {mcpServers.length} total w/ SDKs
          </div>
        </button>

        <button
          onClick={() => setActiveTab('mcp')}
          className={`rounded-xl border p-4 text-left transition ${
            exposedMCP > 0
              ? 'border-rose-500/45 bg-rose-950/25 hover:border-rose-400/60'
              : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
          }`}
        >
          <div className="text-[11px] font-medium text-rose-300">Exposed MCP Servers</div>
          <div className="mt-1 font-mono text-2xl font-bold text-rose-200">{exposedMCP}</div>
          <div className="mt-0.5 text-[10px] text-rose-300/75">Non-loopback listeners</div>
        </button>

        <div
          className={`rounded-xl border p-4 ${
            dataFlowRisks > 0
              ? 'border-amber-500/45 bg-amber-950/20'
              : 'border-slate-800 bg-slate-900/60'
          }`}
        >
          <div className="text-[11px] font-medium text-amber-300">DB-to-AI Data-Flow Risks</div>
          <div className="mt-1 font-mono text-2xl font-bold text-amber-200">{dataFlowRisks}</div>
          <div className="mt-0.5 text-[10px] text-amber-300/75">Datastore → SaaS LLM paths</div>
        </div>
      </div>

      {/* DB-to-AI Data-Flow Attack Paths Callout */}
      {dataFlowPaths.length > 0 && (
        <div className="rounded-2xl border border-rose-500/45 bg-rose-950/20 p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-5 w-5 text-rose-400" />
              <h3 className="text-sm font-bold text-white">
                DB-to-AI Data-Flow Attack Paths ({dataFlowPaths.length})
              </h3>
            </div>
            <span className="rounded-md border border-rose-400/40 bg-rose-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-rose-200">
              Tier-1 Datastore → External LLM Risk
            </span>
          </div>
          <p className="mt-1 text-xs text-rose-100/80">
            These applications simultaneously maintain live connections to internal datastores and bundle external SaaS LLM SDKs or emit outbound LLM API traffic.
          </p>

          <div className="mt-4 space-y-3">
            {dataFlowPaths.map((risk) => (
              <div
                key={risk.id}
                className="rounded-xl border border-rose-500/35 bg-slate-950/75 p-4 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={risk.severity} />
                    {onSelectApp && risk.app_id ? (
                      <button
                        onClick={() => onSelectApp(risk.app_id)}
                        className="font-semibold text-indigo-300 hover:underline"
                      >
                        {risk.app_name}
                      </button>
                    ) : (
                      <span className="font-semibold text-white">{risk.app_name}</span>
                    )}
                    <EnvBadge env={risk.environment} />
                    {risk.criticality && (
                      <span className="rounded border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] uppercase text-amber-200">
                        {risk.criticality}
                      </span>
                    )}
                    {risk.team && <span className="text-slate-400">team: {risk.team}</span>}
                  </div>
                  <span className="font-mono text-[10px] text-slate-500">{risk.id}</span>
                </div>

                <div className="mt-2 rounded-lg border border-slate-800 bg-slate-900/90 px-3 py-2 font-mono text-[11px] font-semibold text-rose-200">
                  {risk.path_summary}
                </div>
                <p className="mt-2 text-slate-300">{risk.reason}</p>

                <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                  {(risk.datastores || []).map((ds) => (
                    <span
                      key={ds}
                      className="inline-flex items-center gap-1 rounded border border-sky-500/35 bg-sky-500/10 px-2 py-0.5 font-mono text-[10px] text-sky-200"
                    >
                      <Database className="h-3 w-3" /> {ds}
                    </span>
                  ))}
                  {(risk.ai_providers || []).map((prov) => (
                    <span
                      key={prov}
                      className="inline-flex items-center gap-1 rounded border border-fuchsia-500/35 bg-fuchsia-500/10 px-2 py-0.5 font-mono text-[10px] text-fuchsia-200"
                    >
                      <Sparkles className="h-3 w-3" /> {prov}
                    </span>
                  ))}
                  {(risk.egress_hosts || []).map((eh) => (
                    <span
                      key={eh}
                      className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 font-mono text-[10px] text-rose-200"
                    >
                      <Globe className="h-3 w-3" /> {eh}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {isEmpty ? (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-10 text-center">
          <Bot className="mx-auto h-8 w-8 text-slate-600" />
          <h3 className="mt-3 text-sm font-semibold text-white">No AI workloads, LLM SDKs, or MCP servers detected</h3>
          <p className="mt-1 text-xs text-slate-400">
            Karon continuously monitors running processes, SBOM dependencies, ML-BOM weights, and outbound sockets for Shadow AI and MCP exposure.
          </p>
        </div>
      ) : (
        <>
          {/* Filterable Tabs + Search */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1.5">
              {(
                [
                  { id: 'mcp', label: `MCP Servers & Hardening (${mcpServers.length})` },
                  { id: 'saas', label: `SaaS LLM & Agent SDKs (${saasWorkloads.length})` },
                  { id: 'local', label: `Local Inference & ML-BOM (${localModels.length})` },
                  { id: 'egress', label: `External LLM Egress (${externalEgress.length})` },
                ] as const
              ).map((t) => (
                <button
                  key={t.id}
                  onClick={() => setActiveTab(t.id)}
                  className={`rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
                    activeTab === t.id
                      ? 'bg-indigo-600 text-white'
                      : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>

            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter AI workloads, providers, MCP servers, endpoints..."
              className="w-full max-w-xs rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
            />
          </div>

          {/* Tab 1: MCP Servers & Hardening */}
          {activeTab === 'mcp' && (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60">
              <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
                <div className="flex items-center gap-2">
                  <PlugZap className="h-4 w-4 text-cyan-400" />
                  <h3 className="text-sm font-semibold text-white">
                    MCP Servers &amp; Hardening ({filteredMCP.length})
                  </h3>
                </div>
                <span className="text-xs text-slate-400">Live MCP processes &amp; SBOM SDK detection</span>
              </div>
              <div className="divide-y divide-slate-800/70">
                {filteredMCP.length === 0 ? (
                  <div className="px-5 py-8 text-center text-xs text-slate-500">
                    No MCP servers matched your filter.
                  </div>
                ) : (
                  filteredMCP.map((srv, idx) => (
                    <div
                      key={`${srv.app_id}-${srv.host_id || 'sbom'}-${idx}`}
                      className="space-y-2 px-5 py-4 text-xs"
                    >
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
                        <div className="font-mono text-[11px] text-slate-400">
                          {srv.hostname || 'SBOM-only'}
                          {srv.user ? ` · user: ${srv.user}` : ''}
                          {(srv.listening_ports || []).length > 0
                            ? ` · ports: ${(srv.listening_ports || []).join(', ')}`
                            : ''}
                        </div>
                      </div>

                      {(srv.process_name || srv.framework || srv.runtime) && (
                        <div className="font-mono text-[11px] text-slate-400">
                          {[srv.framework, srv.runtime, srv.process_name].filter(Boolean).join(' · ')}
                        </div>
                      )}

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
                  ))
                )}
              </div>
            </div>
          )}

          {/* Tab 2: SaaS LLM & Agent SDKs */}
          {activeTab === 'saas' && (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60">
              <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
                <div className="flex items-center gap-2">
                  <Sparkles className="h-4 w-4 text-indigo-400" />
                  <h3 className="text-sm font-semibold text-white">
                    SaaS LLM &amp; Agent SDK Workloads ({filteredSaaS.length})
                  </h3>
                </div>
                <span className="text-xs text-slate-400">OpenAI, Anthropic, Bedrock, Vertex, LangChain &amp; CrewAI</span>
              </div>
              <div className="divide-y divide-slate-800/70">
                {filteredSaaS.length === 0 ? (
                  <div className="px-5 py-8 text-center text-xs text-slate-500">
                    No SaaS LLM SDK workloads matched your filter.
                  </div>
                ) : (
                  filteredSaaS.map((w) => (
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
                              <span className="text-[9px] font-bold uppercase text-emerald-400">
                                · loaded
                              </span>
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
          )}

          {/* Tab 3: Local Inference & ML-BOM */}
          {activeTab === 'local' && (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60">
              <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
                <div className="flex items-center gap-2">
                  <Cpu className="h-4 w-4 text-lime-400" />
                  <h3 className="text-sm font-semibold text-white">
                    Local AI Inference Servers, Vector DBs &amp; ML-BOM Models ({filteredLocal.length})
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
                    {filteredLocal.map((m, idx) => (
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
                    {filteredLocal.length === 0 && (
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
          )}

          {/* Tab 4: External LLM Egress */}
          {activeTab === 'egress' && (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60">
              <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
                <div className="flex items-center gap-2">
                  <Globe className="h-4 w-4 text-rose-400" />
                  <h3 className="text-sm font-semibold text-white">
                    Observed External LLM API Egress ({filteredEgress.length})
                  </h3>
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
                    {filteredEgress.map((e, idx) => (
                      <tr
                        key={`${e.source_app_id}-${e.target_host}-${e.target_port}-${idx}`}
                        className="hover:bg-slate-800/30"
                      >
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
                        <td className="px-4 py-2.5 font-mono uppercase text-slate-300">
                          {e.protocol || 'https'}
                        </td>
                      </tr>
                    ))}
                    {filteredEgress.length === 0 && (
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
          )}
        </>
      )}
    </div>
  );
}
