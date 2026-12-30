import { Activity, Download, Filter, ShieldAlert } from 'lucide-react';
import type { AttackPath, TopologyNode } from '../../../lib';
import { TrafficBadges } from './TrafficBadges';

export function TopologyFilterToolbar({
  allEdgesCount,
  protocolCounts,
  protoFilter,
  attackOnly,
  highTrafficOnly,
  onProtoFilterChange,
  onToggleAttackOnly,
  onToggleHighTrafficOnly,
  onExportSvg,
  onExportPng,
}: {
  allEdgesCount: number;
  protocolCounts: [string, number][];
  protoFilter: string;
  attackOnly: boolean;
  highTrafficOnly: boolean;
  onProtoFilterChange: (proto: string) => void;
  onToggleAttackOnly: () => void;
  onToggleHighTrafficOnly: () => void;
  onExportSvg: () => void;
  onExportPng: () => void;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/60 px-4 py-2.5 text-xs">
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="mr-1 inline-flex items-center gap-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
          <Filter className="h-3.5 w-3.5 text-indigo-400" /> Protocol:
        </span>
        <button
          onClick={() => onProtoFilterChange('all')}
          className={`rounded-md px-2.5 py-1 font-mono text-[11px] transition ${
            protoFilter === 'all' ? 'bg-indigo-600 font-semibold text-white' : 'bg-slate-950 text-slate-300 hover:bg-slate-800'
          }`}
        >
          All ({allEdgesCount})
        </button>
        {protocolCounts.map(([proto, count]) => (
          <button
            key={proto}
            onClick={() => onProtoFilterChange(proto)}
            className={`rounded-md px-2.5 py-1 font-mono text-[11px] transition ${
              protoFilter === proto ? 'bg-cyan-600 font-semibold text-white' : 'bg-slate-950 text-slate-300 hover:bg-slate-800'
            }`}
          >
            {proto} ({count})
          </button>
        ))}
        <button
          onClick={onToggleAttackOnly}
          className={`ml-1 inline-flex items-center gap-1 rounded-md border px-2.5 py-1 font-mono text-[11px] transition ${
            attackOnly
              ? 'border-rose-500 bg-rose-600/25 font-semibold text-rose-200'
              : 'border-slate-700 bg-slate-950 text-slate-300 hover:border-rose-500/50'
          }`}
        >
          <ShieldAlert className="h-3 w-3" /> Attack Paths Only
        </button>
        <button
          onClick={onToggleHighTrafficOnly}
          aria-pressed={highTrafficOnly}
          className={`ml-1 inline-flex items-center gap-1 rounded-md border px-2.5 py-1 font-mono text-[11px] transition ${
            highTrafficOnly
              ? 'border-emerald-500 bg-emerald-600/25 font-semibold text-emerald-200'
              : 'border-slate-700 bg-slate-950 text-slate-300 hover:border-emerald-500/50'
          }`}
        >
          <Activity className="h-3 w-3" /> High-Traffic Only
        </button>
      </div>

      <div className="flex items-center gap-2">
        <button
          onClick={onExportSvg}
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1 text-[11px] font-medium text-slate-200 transition hover:border-indigo-500 hover:text-white"
          title="Download standalone SVG architecture diagram"
        >
          <Download className="h-3.5 w-3.5 text-indigo-400" /> Export SVG
        </button>
        <button
          onClick={onExportPng}
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1 text-[11px] font-medium text-slate-200 transition hover:border-cyan-500 hover:text-white"
          title="Download 2x Retina PNG architecture diagram"
        >
          <Download className="h-3.5 w-3.5 text-cyan-400" /> Export PNG
        </button>
      </div>
    </div>
  );
}

function OtelTrafficNodeCard({
  node,
  isFocused,
  onToggleFocus,
  onSelectApp,
}: {
  node: TopologyNode;
  isFocused: boolean;
  onToggleFocus: (id: string) => void;
  onSelectApp: (id: string) => void;
}) {
  const showOtelServiceName = Boolean(node.otel_service_name && node.otel_service_name !== node.label);
  return (
    <div
      className={`rounded-lg border px-3.5 py-2.5 text-xs transition ${
        isFocused ? 'border-cyan-400 bg-slate-900/90' : 'border-slate-800 bg-slate-950/75 hover:border-emerald-500/40'
      }`}
    >
      <div className="flex items-center justify-between gap-2">
        <button
          onClick={() => onToggleFocus(node.id)}
          className="truncate font-mono font-semibold text-white hover:text-cyan-300"
        >
          {node.label}
        </button>
        {node.kind === 'app' && (
          <button
            onClick={() => onSelectApp(node.id)}
            className="shrink-0 text-[10px] font-semibold text-indigo-300 hover:text-indigo-200 hover:underline"
          >
            Inspect
          </button>
        )}
      </div>
      {showOtelServiceName && (
        <div className="mt-0.5 truncate font-mono text-[10px] text-slate-500">otel: {node.otel_service_name}</div>
      )}
      <div className="mt-2">
        <TrafficBadges
          rps={node.request_rate_rps}
          errorRatePct={node.error_rate_pct}
          p95LatencyMs={node.p95_latency_ms}
          trafficTier={node.traffic_tier}
        />
      </div>
    </div>
  );
}

export function OtelTrafficNodesSection({
  nodes,
  focusedNodeId,
  onToggleFocus,
  onSelectApp,
}: {
  nodes: TopologyNode[];
  focusedNodeId: string | null;
  onToggleFocus: (id: string) => void;
  onSelectApp: (id: string) => void;
}) {
  if (nodes.length === 0) return null;
  return (
    <div className="rounded-xl border border-emerald-500/35 bg-emerald-950/15 p-4">
      <div className="mb-3 flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-emerald-300">
        <Activity className="h-4 w-4 text-emerald-400" />
        Live OTel Traffic-Correlated Nodes ({nodes.length})
      </div>
      <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2 lg:grid-cols-3">
        {nodes.map((node) => (
          <OtelTrafficNodeCard
            key={node.id}
            node={node}
            isFocused={focusedNodeId === node.id}
            onToggleFocus={onToggleFocus}
            onSelectApp={onSelectApp}
          />
        ))}
      </div>
    </div>
  );
}

function AttackPathRow({
  attackPath: ap,
  onSelectApp,
}: {
  attackPath: AttackPath;
  onSelectApp: (id: string) => void;
}) {
  const sevBadgeCls = ap.severity === 'CRITICAL' ? 'bg-rose-600/30 text-rose-200' : 'bg-amber-600/25 text-amber-200';
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rose-500/25 bg-slate-950/75 px-3.5 py-2.5 text-xs">
      <div>
        <div className="flex flex-wrap items-center gap-2">
          <span className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${sevBadgeCls}`}>
            {ap.severity}
          </span>
          <button
            onClick={() => onSelectApp(ap.entry_app_id)}
            className="font-mono font-semibold text-white hover:text-indigo-300 hover:underline"
          >
            {ap.summary}
          </button>
          <TrafficBadges
            rps={ap.entry_rps}
            errorRatePct={ap.entry_error_rate_pct}
            trafficTier={ap.entry_traffic_tier}
          />
        </div>
        <div className="mt-0.5 text-[11px] text-slate-400">{ap.reason}</div>
      </div>
    </div>
  );
}

export function AttackPathsSection({
  allCount,
  visibleAttackPaths,
  onSelectApp,
}: {
  allCount: number;
  visibleAttackPaths: AttackPath[];
  onSelectApp: (id: string) => void;
}) {
  if (allCount === 0) return null;
  return (
    <div className="rounded-xl border border-rose-500/40 bg-rose-950/15 p-5">
      <div className="mb-3 flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-rose-300">
        <ShieldAlert className="h-4 w-4 text-rose-400" />
        Live Blast-Radius Attack Paths ({visibleAttackPaths.length})
      </div>
      {visibleAttackPaths.length === 0 ? (
        <div className="rounded-lg border border-slate-800 bg-slate-950/70 px-3.5 py-3 text-xs text-slate-400">
          No active/high-traffic attack paths match the current filter.
        </div>
      ) : (
        <div className="space-y-2">
          {visibleAttackPaths.slice(0, 10).map((ap) => (
            <AttackPathRow key={ap.id} attackPath={ap} onSelectApp={onSelectApp} />
          ))}
        </div>
      )}
    </div>
  );
}
