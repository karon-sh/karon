import { useCallback, useEffect, useMemo, useState } from 'react';
import { Bot, RefreshCw } from 'lucide-react';
import { api } from '../../lib';
import type {
  AIExternalEgressView,
  AILocalModelView,
  AIMCPServerView,
  AIRadarReport,
  AISaaSLLMWorkload,
} from '../../lib';
import { AiDataFlowPathsCallout, AiRadarHeaderAndKpis, type RadarTab } from './ai-radar/AiRadarHeader';
import { McpServersPanel, SaasLlmPanel } from './ai-radar/McpAndSaasPanels';
import { ExternalEgressPanel, LocalModelsPanel } from './ai-radar/LocalAndEgressPanels';

interface Props {
  onSelectApp?: (appId: string) => void;
}

function matchesFields(q: string, fields: (string | undefined)[]): boolean {
  if (!q) return true;
  return fields.filter(Boolean).join(' ').toLowerCase().includes(q);
}

function filterMcp(items: AIMCPServerView[], q: string): AIMCPServerView[] {
  return items.filter((m) =>
    matchesFields(q, [
      m.app_name,
      m.hostname,
      m.process_name,
      m.framework,
      m.exposure,
      m.hardening_status,
      ...(m.sdk_packages || []),
      ...(m.issues || []),
    ])
  );
}

function filterSaas(items: AISaaSLLMWorkload[], q: string): AISaaSLLMWorkload[] {
  return items.filter((w) =>
    matchesFields(q, [
      w.app_name,
      w.team,
      w.primary_provider,
      ...(w.providers || []),
      ...(w.sdks || []).map((s) => `${s.name} ${s.provider}`),
      ...(w.connected_datastores || []),
    ])
  );
}

function filterLocal(items: AILocalModelView[], q: string): AILocalModelView[] {
  return items.filter((m) =>
    matchesFields(q, [
      m.app_name,
      m.hostname,
      m.runtime,
      m.framework,
      m.model_name,
      m.model_format,
      m.kind,
      m.detail,
      m.serving_now ? 'serving now vram' : '',
    ])
  );
}

function filterEgress(items: AIExternalEgressView[], q: string): AIExternalEgressView[] {
  return items.filter((e) =>
    matchesFields(q, [e.source_app_name, e.source_hostname, e.provider, e.target_host, e.target_ip, e.protocol])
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

  const localModels = report?.local_models || [];
  const saasWorkloads = report?.saas_llm_workloads || [];
  const mcpServers = report?.mcp_servers || [];
  const externalEgress = report?.external_llm_egress || [];
  const dataFlowPaths = report?.ai_data_flow_paths || [];
  const q = query.trim().toLowerCase();

  const filteredMCP = useMemo(() => filterMcp(mcpServers, q), [mcpServers, q]);
  const filteredSaaS = useMemo(() => filterSaas(saasWorkloads, q), [saasWorkloads, q]);
  const filteredLocal = useMemo(() => filterLocal(localModels, q), [localModels, q]);
  const filteredEgress = useMemo(() => filterEgress(externalEgress, q), [externalEgress, q]);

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

  const totalCount =
    (report.summary?.total_ai_apps ?? 0) +
    localModels.length +
    saasWorkloads.length +
    mcpServers.length +
    externalEgress.length +
    dataFlowPaths.length;

  const tabs: { id: RadarTab; label: string }[] = [
    { id: 'mcp', label: `MCP Servers & Hardening (${mcpServers.length})` },
    { id: 'saas', label: `SaaS LLM & Agent SDKs (${saasWorkloads.length})` },
    { id: 'local', label: `Local Inference & ML-BOM (${localModels.length})` },
    { id: 'egress', label: `External LLM Egress (${externalEgress.length})` },
  ];

  return (
    <div className="space-y-6">
      <AiRadarHeaderAndKpis report={report} activeTab={activeTab} onSelectTab={setActiveTab} />
      <AiDataFlowPathsCallout paths={dataFlowPaths} onSelectApp={onSelectApp} />

      {totalCount === 0 ? (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-10 text-center">
          <Bot className="mx-auto h-8 w-8 text-slate-600" />
          <h3 className="mt-3 text-sm font-semibold text-white">No AI workloads, LLM SDKs, or MCP servers detected</h3>
          <p className="mt-1 text-xs text-slate-400">
            Karon continuously monitors running processes, SBOM dependencies, ML-BOM weights, and outbound sockets for
            Shadow AI and MCP exposure.
          </p>
        </div>
      ) : (
        <>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1.5">
              {tabs.map((t) => (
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

          {activeTab === 'mcp' && <McpServersPanel items={filteredMCP} onSelectApp={onSelectApp} />}
          {activeTab === 'saas' && <SaasLlmPanel items={filteredSaaS} onSelectApp={onSelectApp} />}
          {activeTab === 'local' && <LocalModelsPanel items={filteredLocal} onSelectApp={onSelectApp} />}
          {activeTab === 'egress' && <ExternalEgressPanel items={filteredEgress} onSelectApp={onSelectApp} />}
        </>
      )}
    </div>
  );
}
