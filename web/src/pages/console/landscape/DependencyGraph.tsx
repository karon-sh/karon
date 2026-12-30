import { useMemo, useRef, useState } from 'react';
import { Activity, Crosshair, Download, ExternalLink, Filter, ShieldAlert, X } from 'lucide-react';
import type { ServiceTopologyResponse, TopologyNode } from '../../../lib';
import {
  buildTopologyLayout,
  computeBlastHighlight,
  computeProtocolCounts,
  exportTopologyPng,
  exportTopologySvg,
  filterTopologyEdges,
  type BlastHighlight,
} from './topologyLayout';
import { TopologySvgCanvas } from './TopologySvgCanvas';
import { TrafficBadges } from './TrafficBadges';

function BlastFocusBanner({
  blastHighlight,
  onSelectApp,
  onClear,
}: {
  blastHighlight: BlastHighlight | null;
  onSelectApp: (id: string) => void;
  onClear: () => void;
}) {
  if (!blastHighlight?.focused) {
    return (
      <div className="text-[11px] text-slate-500">
        Tip: Click any datastore or service node below to highlight its full upstream &amp; downstream blast radius.
      </div>
    );
  }
  const { focused, upstreamNodes, downstreamNodes, kevOnPath } = blastHighlight;
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-cyan-500/40 bg-cyan-950/25 px-4 py-2.5 text-xs">
      <div className="flex flex-wrap items-center gap-2.5">
        <Crosshair className="h-4 w-4 text-cyan-400" />
        <span className="font-semibold text-white">Blast-Radius Focus:</span>
        <span className="rounded bg-slate-900 px-2 py-0.5 font-mono font-bold text-cyan-200">{focused.label}</span>
        <TrafficBadges
          rps={focused.request_rate_rps}
          errorRatePct={focused.error_rate_pct}
          p95LatencyMs={focused.p95_latency_ms}
          trafficTier={focused.traffic_tier}
        />
        <span className="font-mono text-slate-300">
          {upstreamNodes.size} upstream dependent{upstreamNodes.size === 1 ? '' : 's'} · {downstreamNodes.size}{' '}
          downstream target{downstreamNodes.size === 1 ? '' : 's'}
          {kevOnPath > 0 && (
            <span className="ml-1.5 rounded bg-rose-600/30 px-1.5 py-0.5 font-bold text-rose-200">
              {kevOnPath} CISA KEV on path
            </span>
          )}
        </span>
      </div>
      <div className="flex items-center gap-2">
        {focused.kind === 'app' && (
          <button
            onClick={() => onSelectApp(focused.id)}
            className="inline-flex items-center gap-1 rounded-md bg-indigo-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-indigo-500"
          >
            Open App Detail <ExternalLink className="h-3 w-3" />
          </button>
        )}
        <button
          onClick={onClear}
          className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-300 hover:text-white"
        >
          <X className="h-3 w-3" /> Clear Focus
        </button>
      </div>
    </div>
  );
}

export function DependencyGraph({
  topo,
  onSelectApp,
}: {
  topo: ServiceTopologyResponse;
  onSelectApp: (appId: string) => void;
}) {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [protoFilter, setProtoFilter] = useState<string>('all');
  const [attackOnly, setAttackOnly] = useState<boolean>(false);
  const [highTrafficOnly, setHighTrafficOnly] = useState<boolean>(false);
  const [focusedNodeId, setFocusedNodeId] = useState<string | null>(null);

  const allEdges = topo.edges || [];
  const allNodes = topo.nodes || [];
  const allAttackPaths = topo.attack_paths || [];

  const nodeById = useMemo(() => {
    const m = new Map<string, TopologyNode>();
    for (const n of allNodes) m.set(n.id, n);
    return m;
  }, [allNodes]);

  const protocolCounts = useMemo(() => computeProtocolCounts(allEdges), [allEdges]);
  const edges = useMemo(
    () => filterTopologyEdges(allEdges, protoFilter, attackOnly, highTrafficOnly, nodeById),
    [allEdges, protoFilter, attackOnly, highTrafficOnly, nodeById]
  );

  const connectedIds = useMemo(() => {
    const ids = new Set<string>();
    for (const e of edges) {
      ids.add(e.source_id);
      ids.add(e.target_id);
    }
    return ids;
  }, [edges]);

  const activeNodes = useMemo(() => allNodes.filter((n) => connectedIds.has(n.id)), [allNodes, connectedIds]);

  const visibleOtelNodes = useMemo(
    () =>
      activeNodes
        .filter((n) => {
          const hasTelemetry =
            (n.request_rate_rps !== undefined && n.request_rate_rps !== null) || Boolean(n.traffic_tier);
          if (!hasTelemetry) return false;
          if (highTrafficOnly && (n.request_rate_rps ?? 0) <= 0) return false;
          return true;
        })
        .sort((a, b) => (b.request_rate_rps ?? 0) - (a.request_rate_rps ?? 0)),
    [activeNodes, highTrafficOnly]
  );

  const visibleAttackPaths = useMemo(
    () => (highTrafficOnly ? allAttackPaths.filter((ap) => (ap.entry_rps ?? 0) > 0) : allAttackPaths),
    [allAttackPaths, highTrafficOnly]
  );

  const blastHighlight = useMemo(
    () => computeBlastHighlight(focusedNodeId, connectedIds, edges, nodeById),
    [focusedNodeId, connectedIds, edges, nodeById]
  );

  const layout = useMemo(() => buildTopologyLayout(activeNodes), [activeNodes]);

  if (allEdges.length === 0) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-xs text-slate-400">
        No established outbound TCP dependencies reported yet. Run karon-agent on active multi-tier hosts to map live
        service-to-service traffic.
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/60 px-4 py-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="mr-1 inline-flex items-center gap-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            <Filter className="h-3.5 w-3.5 text-indigo-400" /> Protocol:
          </span>
          <button
            onClick={() => setProtoFilter('all')}
            className={`rounded-md px-2.5 py-1 font-mono text-[11px] transition ${
              protoFilter === 'all' ? 'bg-indigo-600 font-semibold text-white' : 'bg-slate-950 text-slate-300 hover:bg-slate-800'
            }`}
          >
            All ({allEdges.length})
          </button>
          {protocolCounts.map(([proto, count]) => (
            <button
              key={proto}
              onClick={() => setProtoFilter(proto)}
              className={`rounded-md px-2.5 py-1 font-mono text-[11px] transition ${
                protoFilter === proto ? 'bg-cyan-600 font-semibold text-white' : 'bg-slate-950 text-slate-300 hover:bg-slate-800'
              }`}
            >
              {proto} ({count})
            </button>
          ))}
          <button
            onClick={() => setAttackOnly((v) => !v)}
            className={`ml-1 inline-flex items-center gap-1 rounded-md border px-2.5 py-1 font-mono text-[11px] transition ${
              attackOnly
                ? 'border-rose-500 bg-rose-600/25 font-semibold text-rose-200'
                : 'border-slate-700 bg-slate-950 text-slate-300 hover:border-rose-500/50'
            }`}
          >
            <ShieldAlert className="h-3 w-3" /> Attack Paths Only
          </button>
          <button
            onClick={() => setHighTrafficOnly((v) => !v)}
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
            onClick={() => exportTopologySvg(svgRef.current, layout.svgW, layout.svgH)}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1 text-[11px] font-medium text-slate-200 transition hover:border-indigo-500 hover:text-white"
            title="Download standalone SVG architecture diagram"
          >
            <Download className="h-3.5 w-3.5 text-indigo-400" /> Export SVG
          </button>
          <button
            onClick={() => exportTopologyPng(svgRef.current, layout.svgW, layout.svgH)}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1 text-[11px] font-medium text-slate-200 transition hover:border-cyan-500 hover:text-white"
            title="Download 2x Retina PNG architecture diagram"
          >
            <Download className="h-3.5 w-3.5 text-cyan-400" /> Export PNG
          </button>
        </div>
      </div>

      <BlastFocusBanner
        blastHighlight={blastHighlight}
        onSelectApp={onSelectApp}
        onClear={() => setFocusedNodeId(null)}
      />

      {activeNodes.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-xs text-slate-400">
          No edges match the active filter ({protoFilter}
          {attackOnly ? ', attack paths only' : ''}
          {highTrafficOnly ? ', high-traffic only' : ''}).
        </div>
      ) : (
        <TopologySvgCanvas
          svgRef={svgRef}
          layout={layout}
          edges={edges}
          activeNodes={activeNodes}
          focusedNodeId={focusedNodeId}
          blastHighlight={blastHighlight}
          onToggleFocus={(id) => setFocusedNodeId((cur) => (cur === id ? null : id))}
          onSelectApp={onSelectApp}
        />
      )}

      {visibleOtelNodes.length > 0 && (
        <div className="rounded-xl border border-emerald-500/35 bg-emerald-950/15 p-4">
          <div className="mb-3 flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-emerald-300">
            <Activity className="h-4 w-4 text-emerald-400" />
            Live OTel Traffic-Correlated Nodes ({visibleOtelNodes.length})
          </div>
          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2 lg:grid-cols-3">
            {visibleOtelNodes.map((node) => (
              <div
                key={node.id}
                className={`rounded-lg border px-3.5 py-2.5 text-xs transition ${
                  focusedNodeId === node.id
                    ? 'border-cyan-400 bg-slate-900/90'
                    : 'border-slate-800 bg-slate-950/75 hover:border-emerald-500/40'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <button
                    onClick={() => setFocusedNodeId((cur) => (cur === node.id ? null : node.id))}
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
                {node.otel_service_name && node.otel_service_name !== node.label && (
                  <div className="mt-0.5 truncate font-mono text-[10px] text-slate-500">
                    otel: {node.otel_service_name}
                  </div>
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
            ))}
          </div>
        </div>
      )}

      {allAttackPaths.length > 0 && (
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
                <div
                  key={ap.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rose-500/25 bg-slate-950/75 px-3.5 py-2.5 text-xs"
                >
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                          ap.severity === 'CRITICAL' ? 'bg-rose-600/30 text-rose-200' : 'bg-amber-600/25 text-amber-200'
                        }`}
                      >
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
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
