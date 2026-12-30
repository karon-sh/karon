import { useMemo, useRef, useState } from 'react';
import { Crosshair, ExternalLink, X } from 'lucide-react';
import type { AttackPath, ServiceTopologyResponse, TopologyEdge, TopologyNode } from '../../../lib';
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
import { AttackPathsSection, OtelTrafficNodesSection, TopologyFilterToolbar } from './DependencyGraphSections';

function buildNodeMap(nodes: TopologyNode[]): Map<string, TopologyNode> {
  const m = new Map<string, TopologyNode>();
  for (const n of nodes) m.set(n.id, n);
  return m;
}

function collectConnectedNodeIds(edges: TopologyEdge[]): Set<string> {
  const ids = new Set<string>();
  for (const e of edges) {
    ids.add(e.source_id);
    ids.add(e.target_id);
  }
  return ids;
}

function hasOtelTelemetry(node: TopologyNode): boolean {
  const hasRps = node.request_rate_rps !== undefined && node.request_rate_rps !== null;
  return hasRps || Boolean(node.traffic_tier);
}

function filterVisibleOtelNodes(nodes: TopologyNode[], highTrafficOnly: boolean): TopologyNode[] {
  return nodes
    .filter((n) => {
      if (!hasOtelTelemetry(n)) return false;
      if (highTrafficOnly && (n.request_rate_rps ?? 0) <= 0) return false;
      return true;
    })
    .sort((a, b) => (b.request_rate_rps ?? 0) - (a.request_rate_rps ?? 0));
}

function filterVisibleAttackPaths(paths: AttackPath[], highTrafficOnly: boolean): AttackPath[] {
  if (!highTrafficOnly) return paths;
  return paths.filter((ap) => (ap.entry_rps ?? 0) > 0);
}

function formatActiveFilterSummary(protoFilter: string, attackOnly: boolean, highTrafficOnly: boolean): string {
  const parts = [protoFilter];
  if (attackOnly) parts.push('attack paths only');
  if (highTrafficOnly) parts.push('high-traffic only');
  return parts.join(', ');
}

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

  const nodeById = useMemo(() => buildNodeMap(allNodes), [allNodes]);
  const protocolCounts = useMemo(() => computeProtocolCounts(allEdges), [allEdges]);
  const edges = useMemo(
    () => filterTopologyEdges(allEdges, protoFilter, attackOnly, highTrafficOnly, nodeById),
    [allEdges, protoFilter, attackOnly, highTrafficOnly, nodeById]
  );
  const connectedIds = useMemo(() => collectConnectedNodeIds(edges), [edges]);
  const activeNodes = useMemo(() => allNodes.filter((n) => connectedIds.has(n.id)), [allNodes, connectedIds]);
  const visibleOtelNodes = useMemo(
    () => filterVisibleOtelNodes(activeNodes, highTrafficOnly),
    [activeNodes, highTrafficOnly]
  );
  const visibleAttackPaths = useMemo(
    () => filterVisibleAttackPaths(allAttackPaths, highTrafficOnly),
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

  const toggleFocus = (id: string) => setFocusedNodeId((cur) => (cur === id ? null : id));

  return (
    <div className="space-y-4">
      <TopologyFilterToolbar
        allEdgesCount={allEdges.length}
        protocolCounts={protocolCounts}
        protoFilter={protoFilter}
        attackOnly={attackOnly}
        highTrafficOnly={highTrafficOnly}
        onProtoFilterChange={setProtoFilter}
        onToggleAttackOnly={() => setAttackOnly((v) => !v)}
        onToggleHighTrafficOnly={() => setHighTrafficOnly((v) => !v)}
        onExportSvg={() => exportTopologySvg(svgRef.current, layout.svgW, layout.svgH)}
        onExportPng={() => exportTopologyPng(svgRef.current, layout.svgW, layout.svgH)}
      />

      <BlastFocusBanner
        blastHighlight={blastHighlight}
        onSelectApp={onSelectApp}
        onClear={() => setFocusedNodeId(null)}
      />

      {activeNodes.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-xs text-slate-400">
          No edges match the active filter ({formatActiveFilterSummary(protoFilter, attackOnly, highTrafficOnly)}).
        </div>
      ) : (
        <TopologySvgCanvas
          svgRef={svgRef}
          layout={layout}
          edges={edges}
          activeNodes={activeNodes}
          focusedNodeId={focusedNodeId}
          blastHighlight={blastHighlight}
          onToggleFocus={toggleFocus}
          onSelectApp={onSelectApp}
        />
      )}

      <OtelTrafficNodesSection
        nodes={visibleOtelNodes}
        focusedNodeId={focusedNodeId}
        onToggleFocus={toggleFocus}
        onSelectApp={onSelectApp}
      />

      <AttackPathsSection
        allCount={allAttackPaths.length}
        visibleAttackPaths={visibleAttackPaths}
        onSelectApp={onSelectApp}
      />
    </div>
  );
}
