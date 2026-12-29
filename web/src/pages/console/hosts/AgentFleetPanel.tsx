import { Activity, AlertTriangle, CheckCircle2, Lock, ShieldAlert } from 'lucide-react';
import type { AgentFleetSummary, AgentHealthView } from '../../../lib';
import { PlatformBadge } from '../../../components/ui';

function AgentStatusPill({ status }: { status: string }) {
  if (status === 'online') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
        <CheckCircle2 className="h-3 w-3" /> Online
      </span>
    );
  }
  if (status === 'stale') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-300">
        <AlertTriangle className="h-3 w-3" /> Stale
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-[11px] font-medium text-rose-300">
      <ShieldAlert className="h-3 w-3" /> Offline
    </span>
  );
}

function AgentMtlsCell({ agent }: { agent: AgentHealthView }) {
  if (!agent.mtls_cn) {
    return <span className="text-slate-500">Bearer / open</span>;
  }
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <span className="inline-flex items-center gap-1 font-mono text-indigo-300">
        <Lock className="h-3 w-3" /> {agent.mtls_cn}
      </span>
      {agent.mtls_status === 'expired' && (
        <span className="rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-rose-300">
          EXPIRED
        </span>
      )}
      {agent.mtls_status === 'expiring_soon' && (
        <span className="rounded border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-300">
          Expires in {agent.mtls_days_remaining}d
        </span>
      )}
      {agent.mtls_status === 'valid' && agent.mtls_days_remaining !== undefined && (
        <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
          {agent.mtls_days_remaining}d left
        </span>
      )}
    </div>
  );
}

function AgentRow({ agent }: { agent: AgentHealthView }) {
  return (
    <tr className="hover:bg-slate-800/30">
      <td className="px-4 py-3">
        <div className="font-mono font-semibold text-white">{agent.agent_id}</div>
        <div className="mt-0.5 flex items-center gap-2 text-[11px] text-slate-400">
          <span>{agent.hostname}</span>
          <PlatformBadge platform={agent.platform} />
        </div>
      </td>
      <td className="px-4 py-3">
        <AgentStatusPill status={agent.status} />
      </td>
      <td className="px-4 py-3 font-mono">
        <span className={agent.version_drift ? 'text-amber-300' : 'text-slate-200'}>
          v{agent.agent_version || '—'}
        </span>
        {agent.version_drift && (
          <span className="ml-1.5 rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-300">drift</span>
        )}
      </td>
      <td className="px-4 py-3">
        <AgentMtlsCell agent={agent} />
      </td>
      <td className="px-4 py-3 text-slate-300">
        <div className="flex items-center gap-1.5">
          <Activity className="h-3 w-3 text-slate-500" />
          <span>{agent.syft_available ? `Syft ${agent.syft_version || ''}`.trim() : 'Native'}</span>
          <span className="font-mono text-[11px] text-slate-500">({agent.last_duration_ms}ms)</span>
        </div>
      </td>
      <td className="px-4 py-3 text-right font-mono text-slate-300">{agent.snapshot_count}</td>
    </tr>
  );
}

interface Props {
  fleet: AgentFleetSummary | null;
  fleetLoading: boolean;
  fleetError: string;
  expiringMTLS: number;
}

export function AgentFleetPanel({ fleet, fleetLoading, fleetError, expiringMTLS }: Props) {
  const agents = fleet?.agents || [];
  const staleOrOffline = (fleet?.stale_agents ?? 0) + (fleet?.offline_agents ?? 0);
  const driftCount = fleet?.version_drift_agents ?? 0;

  return (
    <div className="space-y-4">
      {fleetError && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
          Failed to load connected agent fleet: {fleetError}
        </div>
      )}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">Online Agents</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-bold text-emerald-400">{fleet?.online_agents ?? 0}</span>
            <span className="text-xs text-slate-500">/ {fleet?.total_agents ?? 0}</span>
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">Stale / Offline</div>
          <div className="mt-1 font-mono text-2xl font-bold text-amber-300">{staleOrOffline}</div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">mTLS Verified</div>
          <div className="mt-1 font-mono text-2xl font-bold text-indigo-300">{fleet?.mtls_authenticated ?? 0}</div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            mTLS Certs ≤30d / Expired
          </div>
          <div className={`mt-1 font-mono text-2xl font-bold ${expiringMTLS > 0 ? 'text-rose-400' : 'text-emerald-400'}`}>
            {expiringMTLS}
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">Version Drift</div>
          <div className={`mt-1 font-mono text-2xl font-bold ${driftCount > 0 ? 'text-amber-300' : 'text-slate-200'}`}>
            {driftCount}
          </div>
        </div>
      </div>

      <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 bg-slate-950/70 text-[11px] uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-4 py-3">Agent &amp; Host</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Version</th>
              <th className="px-4 py-3">mTLS Client Identity &amp; Expiry</th>
              <th className="px-4 py-3">Scanner</th>
              <th className="px-4 py-3 text-right">Sweeps</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {agents.map((a) => (
              <AgentRow key={a.agent_id} agent={a} />
            ))}
            {fleetLoading && !fleet ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                  Loading connected agent heartbeats...
                </td>
              </tr>
            ) : agents.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                  No agent heartbeats recorded yet. Connect a host or daemon to see live agent health and mTLS expiry
                  status.
                </td>
              </tr>
            ) : null}
          </tbody>
        </table>
      </div>
    </div>
  );
}
