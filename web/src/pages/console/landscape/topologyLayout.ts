import type { TopologyEdge, TopologyNode } from '../../../lib';

export interface BlastHighlight {
  focused?: TopologyNode;
  upstreamNodes: Set<string>;
  downstreamNodes: Set<string>;
  allHighlightedNodes: Set<string>;
  highlightedEdgeIds: Set<string>;
  kevOnPath: number;
}

export interface TopologyColumn {
  title: string;
  nodes: TopologyNode[];
  x: number;
}

export interface TopologyLayout {
  columns: TopologyColumn[];
  svgW: number;
  svgH: number;
  pos: Record<string, { x: number; y: number }>;
}

export function computeProtocolCounts(allEdges: TopologyEdge[]): [string, number][] {
  const counts = new Map<string, number>();
  for (const e of allEdges) {
    const proto = (e.protocol || 'tcp').toLowerCase();
    counts.set(proto, (counts.get(proto) || 0) + 1);
  }
  return Array.from(counts.entries()).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
}

export function filterTopologyEdges(
  allEdges: TopologyEdge[],
  protoFilter: string,
  attackOnly: boolean,
  highTrafficOnly = false,
  nodeById?: Map<string, TopologyNode>
): TopologyEdge[] {
  return allEdges.filter((e) => {
    if (protoFilter !== 'all' && (e.protocol || 'tcp').toLowerCase() !== protoFilter) return false;
    if (attackOnly && !e.is_attack_path) return false;
    if (highTrafficOnly && nodeById) {
      const srcRps = nodeById.get(e.source_id)?.request_rate_rps ?? 0;
      const tgtRps = nodeById.get(e.target_id)?.request_rate_rps ?? 0;
      if (srcRps <= 0 && tgtRps <= 0) return false;
    }
    return true;
  });
}

function bfsTraverse(
  startId: string,
  edges: TopologyEdge[],
  direction: 'up' | 'down',
  highlightedEdgeIds: Set<string>
): Set<string> {
  const result = new Set<string>();
  const queue = [startId];
  const visited = new Set<string>([startId]);
  while (queue.length > 0) {
    const cur = queue.shift()!;
    for (const e of edges) {
      const match = direction === 'up' ? e.target_id === cur : e.source_id === cur;
      if (!match) continue;
      highlightedEdgeIds.add(e.id);
      const next = direction === 'up' ? e.source_id : e.target_id;
      if (!visited.has(next)) {
        visited.add(next);
        result.add(next);
        queue.push(next);
      }
    }
  }
  return result;
}

export function computeBlastHighlight(
  focusedNodeId: string | null,
  connectedIds: Set<string>,
  edges: TopologyEdge[],
  nodeById: Map<string, TopologyNode>
): BlastHighlight | null {
  if (!focusedNodeId || !connectedIds.has(focusedNodeId)) return null;
  const highlightedEdgeIds = new Set<string>();
  const upstreamNodes = bfsTraverse(focusedNodeId, edges, 'up', highlightedEdgeIds);
  const downstreamNodes = bfsTraverse(focusedNodeId, edges, 'down', highlightedEdgeIds);
  const allHighlightedNodes = new Set<string>([focusedNodeId, ...upstreamNodes, ...downstreamNodes]);
  let kevOnPath = 0;
  for (const id of allHighlightedNodes) {
    kevOnPath += nodeById.get(id)?.kev_count || 0;
  }
  return {
    focused: nodeById.get(focusedNodeId),
    upstreamNodes,
    downstreamNodes,
    allHighlightedNodes,
    highlightedEdgeIds,
    kevOnPath,
  };
}

export function buildTopologyLayout(activeNodes: TopologyNode[]): TopologyLayout {
  const entryNodes = activeNodes.filter(
    (n) => n.kind === 'app' && (n.exposure === 'internet-exposed' || n.kev_count > 0)
  );
  const entrySet = new Set(entryNodes.map((n) => n.id));
  const midNodes = activeNodes.filter((n) => n.kind === 'app' && !entrySet.has(n.id));
  const dataNodes = activeNodes.filter((n) => n.kind !== 'app');

  const columns: TopologyColumn[] = [
    { title: 'EXPOSED / KEV ENTRY', nodes: entryNodes, x: 140 },
    { title: 'INTERNAL SERVICES', nodes: midNodes, x: 470 },
    { title: 'DATASTORES & TARGETS', nodes: dataNodes, x: 800 },
  ];

  const maxRows = Math.max(3, entryNodes.length, midNodes.length, dataNodes.length);
  const svgW = 960;
  const svgH = Math.max(320, maxRows * 74 + 70);

  const pos: Record<string, { x: number; y: number }> = {};
  for (const col of columns) {
    const gap = (svgH - 70) / Math.max(1, col.nodes.length);
    col.nodes.forEach((n, idx) => {
      pos[n.id] = { x: col.x, y: 55 + gap * idx + gap / 2 };
    });
  }
  return { columns, svgW, svgH, pos };
}

export function getNodeColor(n: TopologyNode): { fill: string; stroke: string; text: string } {
  if (n.kind === 'datastore') return { fill: '#082f49', stroke: '#38bdf8', text: '#bae6fd' };
  if (n.risk_tier === 'critical') return { fill: '#4c0519', stroke: '#fb7185', text: '#fecdd3' };
  if (n.risk_tier === 'high') return { fill: '#451a03', stroke: '#f59e0b', text: '#fde68a' };
  return { fill: '#0f172a', stroke: '#6366f1', text: '#e0e7ff' };
}

function buildStandaloneSVG(svgEl: SVGSVGElement | null, svgW: number, svgH: number): string | null {
  if (!svgEl) return null;
  const clone = svgEl.cloneNode(true) as SVGSVGElement;
  clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
  clone.setAttribute('width', String(svgW));
  clone.setAttribute('height', String(svgH));
  const bg = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
  bg.setAttribute('width', '100%');
  bg.setAttribute('height', '100%');
  bg.setAttribute('fill', '#020617');
  clone.insertBefore(bg, clone.firstChild);
  return new XMLSerializer().serializeToString(clone);
}

function triggerDownload(href: string, filename: string): void {
  const a = document.createElement('a');
  a.href = href;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
}

export function exportTopologySvg(svgEl: SVGSVGElement | null, svgW: number, svgH: number): void {
  const xml = buildStandaloneSVG(svgEl, svgW, svgH);
  if (!xml) return;
  const blob = new Blob([xml], { type: 'image/svg+xml;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  triggerDownload(url, `karon-topology-${new Date().toISOString().slice(0, 10)}.svg`);
  URL.revokeObjectURL(url);
}

export function exportTopologyPng(svgEl: SVGSVGElement | null, svgW: number, svgH: number): void {
  const xml = buildStandaloneSVG(svgEl, svgW, svgH);
  if (!xml) return;
  const svgBlob = new Blob([xml], { type: 'image/svg+xml;charset=utf-8' });
  const url = URL.createObjectURL(svgBlob);
  const img = new Image();
  img.onload = () => {
    const scale = 2;
    const canvas = document.createElement('canvas');
    canvas.width = svgW * scale;
    canvas.height = svgH * scale;
    const ctx = canvas.getContext('2d');
    if (ctx) {
      ctx.fillStyle = '#020617';
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.scale(scale, scale);
      ctx.drawImage(img, 0, 0, svgW, svgH);
      triggerDownload(canvas.toDataURL('image/png'), `karon-topology-${new Date().toISOString().slice(0, 10)}.png`);
    }
    URL.revokeObjectURL(url);
  };
  img.src = url;
}
