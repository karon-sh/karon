import { ArrowRight, Bot, Flame, KeyRound, Sparkles, Target } from 'lucide-react';
import type { OverviewResponse } from '../../../lib';

interface Props {
  data: OverviewResponse;
  onNavigate: (tab: string) => void;
}

export function OverviewActionQueue({ data, onNavigate }: Props) {
  const staleTargets = data.stale_deploy_targets || 0;
  const activeCampaigns = data.active_campaigns || 0;
  const weakCrypto = data.weak_crypto_assets || 0;
  const quantumVuln = data.quantum_vulnerable_assets || 0;
  const aiApps = data.ai_apps_count || 0;
  const mcpServers = data.mcp_servers_count || 0;
  const exploitableCves = data.exploitable_cves || 0;
  const kevCount = data.kev_count || 0;

  return (
    <div className="space-y-2.5">
      <div className="flex items-center justify-between">
        <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400">
          Action Queue &amp; Enterprise Risk Radar
        </h3>
        <span className="text-[11px] text-slate-500">Click any card to triage live telemetry</span>
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <button
          onClick={() => onNavigate('campaigns')}
          className={`group rounded-xl border p-4 text-left transition ${
            staleTargets > 0
              ? 'border-rose-500/45 bg-rose-950/20 hover:border-rose-400/70'
              : 'border-slate-800 bg-slate-900/60 hover:border-indigo-500/45'
          }`}
        >
          <div className="flex items-center justify-between">
            <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-indigo-300">
              <Target className="h-4 w-4 text-indigo-400" /> Remediation Campaigns
            </span>
            <ArrowRight className="h-3.5 w-3.5 text-slate-500 transition group-hover:translate-x-0.5 group-hover:text-indigo-300" />
          </div>
          <div className="mt-2 flex flex-wrap items-baseline gap-2">
            <span className="font-mono text-2xl font-bold text-white">{activeCampaigns}</span>
            <span className="text-xs text-slate-400">active</span>
            {staleTargets > 0 && (
              <span className="inline-flex items-center gap-1 rounded border border-rose-500/50 bg-rose-600/25 px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase text-rose-200">
                <Flame className="h-3 w-3" /> {staleTargets} stale deploy
              </span>
            )}
          </div>
          <p className="mt-1 text-[11px] text-slate-400">
            {staleTargets > 0
              ? 'Merged PRs still running old artifacts in prod'
              : 'Closed-loop PR to live prod verification'}
          </p>
        </button>

        <button
          onClick={() => onNavigate('cbom')}
          className="group rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-left transition hover:border-amber-500/45"
        >
          <div className="flex items-center justify-between">
            <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-300">
              <KeyRound className="h-4 w-4 text-amber-400" /> Crypto &amp; PQC CBOM
            </span>
            <ArrowRight className="h-3.5 w-3.5 text-slate-500 transition group-hover:translate-x-0.5 group-hover:text-amber-300" />
          </div>
          <div className="mt-2 flex flex-wrap items-baseline gap-2">
            <span className="font-mono text-2xl font-bold text-white">{weakCrypto}</span>
            <span className="text-xs text-rose-300">weak classic</span>
            {quantumVuln > 0 && <span className="font-mono text-[11px] text-amber-300">· {quantumVuln} PQC</span>}
          </div>
          <p className="mt-1 text-[11px] text-slate-400">CycloneDX 1.6 TLS certs, key sizes &amp; crypto libs</p>
        </button>

        <button
          onClick={() => onNavigate('ai')}
          className="group rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-left transition hover:border-cyan-500/45"
        >
          <div className="flex items-center justify-between">
            <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-300">
              <Bot className="h-4 w-4 text-cyan-400" /> AI &amp; MCP Radar
            </span>
            <ArrowRight className="h-3.5 w-3.5 text-slate-500 transition group-hover:translate-x-0.5 group-hover:text-cyan-300" />
          </div>
          <div className="mt-2 flex flex-wrap items-baseline gap-2">
            <span className="font-mono text-2xl font-bold text-white">{aiApps}</span>
            <span className="text-xs text-slate-400">AI apps</span>
            {mcpServers > 0 && (
              <span className="rounded border border-cyan-500/40 bg-cyan-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-cyan-200">
                {mcpServers} MCP
              </span>
            )}
          </div>
          <p className="mt-1 text-[11px] text-slate-400">Shadow LLMs, ML-BOM weights &amp; DB-to-AI flows</p>
        </button>

        <button
          onClick={() => onNavigate('vulnerabilities')}
          className="group rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-left transition hover:border-emerald-500/45"
        >
          <div className="flex items-center justify-between">
            <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-300">
              <Sparkles className="h-4 w-4 text-emerald-400" /> Top-3 Impact Fixes
            </span>
            <ArrowRight className="h-3.5 w-3.5 text-slate-500 transition group-hover:translate-x-0.5 group-hover:text-emerald-300" />
          </div>
          <div className="mt-2 flex flex-wrap items-baseline gap-2">
            <span className="font-mono text-2xl font-bold text-white">{exploitableCves}</span>
            <span className="text-xs text-slate-400">exploitable</span>
            {kevCount > 0 && <span className="font-mono text-[11px] font-semibold text-rose-300">· {kevCount} KEV</span>}
          </div>
          <p className="mt-1 text-[11px] text-slate-400">Highest-leverage package upgrades &amp; OpenVEX</p>
        </button>
      </div>
    </div>
  );
}
