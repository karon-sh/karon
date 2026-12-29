import { useEffect, useState } from 'react';
import { Radio, Server } from 'lucide-react';
import { api } from '../../lib';
import type { AgentFleetSummary, HostSummary } from '../../lib';
import { extractDistinctPlatforms, filterHostsByPlatform } from '../../utils/inventoryFilters';
import { AgentFleetPanel } from './hosts/AgentFleetPanel';
import { HostCardGrid } from './hosts/HostCardGrid';

interface Props {
  hosts: HostSummary[];
}

export function HostsPage({ hosts }: Props) {
  const [subTab, setSubTab] = useState<'hosts' | 'agents'>('hosts');
  const [platform, setPlatform] = useState('all');
  const [fleet, setFleet] = useState<AgentFleetSummary | null>(null);
  const [fleetLoading, setFleetLoading] = useState(true);
  const [fleetError, setFleetError] = useState('');

  useEffect(() => {
    let cancelled = false;
    setFleetLoading(true);
    setFleetError('');
    api
      .getAgentFleet()
      .then((res) => {
        if (!cancelled) setFleet(res);
      })
      .catch((e) => {
        if (!cancelled) {
          setFleet(null);
          setFleetError(String(e));
        }
      })
      .finally(() => {
        if (!cancelled) setFleetLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [hosts.length]);

  const platforms = extractDistinctPlatforms(hosts);
  const filtered = filterHostsByPlatform(hosts, platform);
  const expiringMTLS = (fleet?.mtls_expiring_soon || 0) + (fleet?.mtls_expired || 0);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-xl border border-slate-800 bg-slate-900/80 p-1">
          <button
            onClick={() => setSubTab('hosts')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              subTab === 'hosts' ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Server className="h-3.5 w-3.5" /> Infrastructure Hosts ({hosts.length})
          </button>
          <button
            onClick={() => setSubTab('agents')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              subTab === 'agents' ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Radio className="h-3.5 w-3.5" /> Connected Agents &amp; mTLS ({fleet?.total_agents ?? 0})
            {expiringMTLS > 0 && (
              <span className="rounded-full bg-amber-500/20 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                {expiringMTLS} cert alert
              </span>
            )}
          </button>
        </div>
      </div>

      {subTab === 'agents' ? (
        <AgentFleetPanel
          fleet={fleet}
          fleetLoading={fleetLoading}
          fleetError={fleetError}
          expiringMTLS={expiringMTLS}
        />
      ) : (
        <HostCardGrid
          totalCount={hosts.length}
          platforms={platforms}
          platform={platform}
          filtered={filtered}
          onSelectPlatform={setPlatform}
        />
      )}
    </div>
  );
}
