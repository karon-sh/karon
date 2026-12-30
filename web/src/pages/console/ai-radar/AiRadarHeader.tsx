import { Bot, Database, Globe, ShieldAlert, Sparkles } from 'lucide-react';
import type { AIDataFlowRisk, AIRadarReport } from '../../../lib';
import { EnvBadge, SeverityBadge } from '../../../components/ui';

export type RadarTab = 'mcp' | 'saas' | 'local' | 'egress';

function AiRadarBanner({ shadowFindings, generatedAt }: { shadowFindings: number; generatedAt?: string }) {
  return (
    <div className="rounded-2xl border border-indigo-500/30 bg-indigo-950/20 p-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <Bot className="h-5 w-5 text-indigo-400" />
            <h2 className="text-base font-bold text-white">Shadow AI, SaaS LLM Egress &amp; MCP Security Radar</h2>
            {shadowFindings > 0 && (
              <span className="rounded-md border border-fuchsia-500/45 bg-fuchsia-500/20 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-fuchsia-200">
                {shadowFindings} Shadow AI Finding{shadowFindings === 1 ? '' : 's'}
              </span>
            )}
          </div>
          <p className="text-xs text-slate-300">
            Discovers live local LLM servers (Ollama, vLLM, Triton), ML-BOM model weights, SaaS LLM SDKs (OpenAI,
            Anthropic, Bedrock, Vertex), Model Context Protocol (MCP) tool servers, and Tier-1 DB-to-AI exfiltration
            paths.
          </p>
        </div>
        <div className="font-mono text-[11px] text-slate-400">Generated: {generatedAt || '—'}</div>
      </div>
    </div>
  );
}

export function AiRadarHeaderAndKpis({
  report,
  activeTab,
  onSelectTab,
}: {
  report: AIRadarReport;
  activeTab: RadarTab;
  onSelectTab: (tab: RadarTab) => void;
}) {
  const summary = report.summary;
  const saasWorkloads = report.saas_llm_workloads || [];
  const mcpServers = report.mcp_servers || [];
  const externalEgress = report.external_llm_egress || [];
  const dataFlowPaths = report.ai_data_flow_paths || [];

  const localInference = summary?.local_inference_servers ?? 0;
  const mlBomModels = summary?.ml_bom_models ?? 0;
  const servingNowModels = summary?.serving_now_models ?? 0;
  const exposedMCP = summary?.exposed_mcp_servers ?? 0;
  const dataFlowRisks = summary?.ai_data_flow_risks ?? dataFlowPaths.length;

  return (
    <>
      <AiRadarBanner shadowFindings={summary?.shadow_ai_findings ?? 0} generatedAt={report.generated_at} />

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-7">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="text-[11px] font-medium text-slate-400">Total AI Apps</div>
          <div className="mt-1 font-mono text-2xl font-bold text-white">{summary?.total_ai_apps ?? 0}</div>
          <div className="mt-0.5 text-[10px] text-slate-500">Across local, SaaS &amp; MCP</div>
        </div>

        <button
          onClick={() => onSelectTab('local')}
          className={`rounded-xl border p-4 text-left transition ${
            activeTab === 'local'
              ? 'border-lime-500/50 bg-lime-950/25'
              : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
          }`}
        >
          <div className="text-[11px] font-medium text-lime-300">Local LLMs &amp; ML-BOM</div>
          <div className="mt-1 font-mono text-2xl font-bold text-white">{localInference + mlBomModels}</div>
          <div className="mt-0.5 text-[10px] text-slate-400">
            {localInference} servers · {mlBomModels} models
          </div>
        </button>

        <button
          onClick={() => onSelectTab('local')}
          className={`rounded-xl border p-4 text-left transition ${
            servingNowModels > 0
              ? 'border-emerald-500/45 bg-emerald-950/20 hover:border-emerald-400/60'
              : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
          }`}
        >
          <div className="text-[11px] font-medium text-emerald-300">Serving Now (VRAM)</div>
          <div className="mt-1 font-mono text-2xl font-bold text-emerald-200">{servingNowModels}</div>
          <div className="mt-0.5 text-[10px] text-emerald-300/75">Active GPU-loaded models</div>
        </button>

        <button
          onClick={() => onSelectTab('saas')}
          className={`rounded-xl border p-4 text-left transition ${
            activeTab === 'saas'
              ? 'border-indigo-500/50 bg-indigo-950/25'
              : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
          }`}
        >
          <div className="text-[11px] font-medium text-indigo-300">SaaS LLM SDK Apps</div>
          <div className="mt-1 font-mono text-2xl font-bold text-white">
            {summary?.saas_llm_sdk_apps ?? saasWorkloads.length}
          </div>
          <div className="mt-0.5 text-[10px] text-slate-400">
            {externalEgress.length} live API egress edge{externalEgress.length === 1 ? '' : 's'}
          </div>
        </button>

        <button
          onClick={() => onSelectTab('mcp')}
          className={`rounded-xl border p-4 text-left transition ${
            activeTab === 'mcp'
              ? 'border-cyan-500/50 bg-cyan-950/25'
              : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
          }`}
        >
          <div className="text-[11px] font-medium text-cyan-300">Live MCP Servers</div>
          <div className="mt-1 font-mono text-2xl font-bold text-white">{summary?.live_mcp_servers ?? 0}</div>
          <div className="mt-0.5 text-[10px] text-slate-400">{mcpServers.length} total w/ SDKs</div>
        </button>

        <button
          onClick={() => onSelectTab('mcp')}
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
            dataFlowRisks > 0 ? 'border-amber-500/45 bg-amber-950/20' : 'border-slate-800 bg-slate-900/60'
          }`}
        >
          <div className="text-[11px] font-medium text-amber-300">DB-to-AI Data-Flow Risks</div>
          <div className="mt-1 font-mono text-2xl font-bold text-amber-200">{dataFlowRisks}</div>
          <div className="mt-0.5 text-[10px] text-amber-300/75">Datastore → SaaS LLM paths</div>
        </div>
      </div>
    </>
  );
}

export function AiDataFlowPathsCallout({
  paths,
  onSelectApp,
}: {
  paths: AIDataFlowRisk[];
  onSelectApp?: (appId: string) => void;
}) {
  if (paths.length === 0) return null;
  return (
    <div className="rounded-2xl border border-rose-500/45 bg-rose-950/20 p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <ShieldAlert className="h-5 w-5 text-rose-400" />
          <h3 className="text-sm font-bold text-white">DB-to-AI Data-Flow Attack Paths ({paths.length})</h3>
        </div>
        <span className="rounded-md border border-rose-400/40 bg-rose-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-rose-200">
          Tier-1 Datastore → External LLM Risk
        </span>
      </div>
      <p className="mt-1 text-xs text-rose-100/80">
        These applications simultaneously maintain live connections to internal datastores and bundle external SaaS LLM
        SDKs or emit outbound LLM API traffic.
      </p>

      <div className="mt-4 space-y-3">
        {paths.map((risk) => (
          <div key={risk.id} className="rounded-xl border border-rose-500/35 bg-slate-950/75 p-4 text-xs">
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
  );
}
