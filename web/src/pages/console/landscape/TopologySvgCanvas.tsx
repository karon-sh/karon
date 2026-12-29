import type { RefObject } from 'react';
import type { TopologyEdge, TopologyNode } from '../../../lib';
import { getNodeColor, type BlastHighlight, type TopologyLayout } from './topologyLayout';

function TopologyEdgePath({
  edge: e,
  s,
  t,
  blastHighlight,
}: {
  edge: TopologyEdge;
  s: { x: number; y: number };
  t: { x: number; y: number };
  blastHighlight: BlastHighlight | null;
}) {
  const x1 = s.x + 92;
  const x2 = t.x - 92;
  const mx = (x1 + x2) / 2;
  const dy = Math.abs(s.y - t.y) < 10 && Math.abs(s.x - t.x) < 10 ? 35 : 0;
  const pathD =
    s.x === t.x
      ? `M ${s.x + 90} ${s.y} C ${s.x + 150} ${s.y}, ${t.x + 150} ${t.y}, ${t.x + 90} ${t.y}`
      : `M ${x1} ${s.y} C ${mx} ${s.y - dy}, ${mx} ${t.y + dy}, ${x2} ${t.y}`;

  const isFocusedEdge = Boolean(blastHighlight && blastHighlight.highlightedEdgeIds.has(e.id));
  const isHighlighted = !blastHighlight || isFocusedEdge;
  const edgeStroke = e.is_attack_path ? '#fb7185' : isFocusedEdge ? '#38bdf8' : '#475569';
  const marker = e.is_attack_path
    ? 'url(#arrow-attack)'
    : isFocusedEdge
    ? 'url(#arrow-focus)'
    : 'url(#arrow-normal)';
  const strokeWidth = isFocusedEdge ? 2.6 : e.is_attack_path ? 2.4 : 1.5;
  const textColor = e.is_attack_path ? '#fda4af' : isFocusedEdge ? '#7dd3fc' : '#94a3b8';

  return (
    <g opacity={isHighlighted ? 1 : 0.14}>
      <path
        d={pathD}
        fill="none"
        stroke={edgeStroke}
        strokeWidth={strokeWidth}
        strokeDasharray={e.is_attack_path ? '6 3' : undefined}
        markerEnd={marker}
      />
      <text
        x={(s.x + t.x) / 2}
        y={(s.y + t.y) / 2 - 5}
        textAnchor="middle"
        fill={textColor}
        fontSize="9.5"
        fontFamily="monospace"
      >
        {e.protocol}:{e.port}
      </text>
    </g>
  );
}

function formatNodeSubtitle(n: TopologyNode): string {
  if (n.kind === 'datastore') return 'LIVE DATASTORE';
  const kevPrefix = n.kev_count > 0 ? `${n.kev_count} KEV · ` : '';
  const eolSuffix = n.has_eol ? ' · EOL' : '';
  return `${kevPrefix}${n.criticality || 'tier-2'}${eolSuffix}`;
}

function TopologyNodeBox({
  node: n,
  pos,
  isSelected,
  isHighlighted,
  onToggleFocus,
  onSelectApp,
}: {
  node: TopologyNode;
  pos: { x: number; y: number };
  isSelected: boolean;
  isHighlighted: boolean;
  onToggleFocus: (id: string) => void;
  onSelectApp: (id: string) => void;
}) {
  const c = getNodeColor(n);
  const label = n.label.length > 22 ? `${n.label.slice(0, 21)}…` : n.label;

  return (
    <g
      transform={`translate(${pos.x - 90}, ${pos.y - 24})`}
      onClick={() => onToggleFocus(n.id)}
      onDoubleClick={() => n.kind === 'app' && onSelectApp(n.id)}
      style={{ cursor: 'pointer' }}
      opacity={isHighlighted ? 1 : 0.18}
      role="button"
      aria-label={`Focus blast radius for ${n.label}`}
    >
      <rect
        width="180"
        height="48"
        rx="10"
        fill={c.fill}
        stroke={isSelected ? '#38bdf8' : c.stroke}
        strokeWidth={isSelected ? 3 : n.kev_count > 0 ? 2 : 1.3}
      />
      <text x="10" y="20" fill={c.text} fontSize="11.5" fontWeight="700" fontFamily="monospace">
        {label}
      </text>
      <text x="10" y="36" fill="#94a3b8" fontSize="9.5" fontFamily="monospace">
        {formatNodeSubtitle(n)}
      </text>
    </g>
  );
}

interface CanvasProps {
  svgRef: RefObject<SVGSVGElement | null>;
  layout: TopologyLayout;
  edges: TopologyEdge[];
  activeNodes: TopologyNode[];
  focusedNodeId: string | null;
  blastHighlight: BlastHighlight | null;
  onToggleFocus: (id: string) => void;
  onSelectApp: (id: string) => void;
}

export function TopologySvgCanvas({
  svgRef,
  layout,
  edges,
  activeNodes,
  focusedNodeId,
  blastHighlight,
  onToggleFocus,
  onSelectApp,
}: CanvasProps) {
  const { columns, svgW, svgH, pos } = layout;

  return (
    <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-950/80 p-4">
      <svg
        ref={svgRef}
        viewBox={`0 0 ${svgW} ${svgH}`}
        className="min-w-[760px] w-full"
        role="img"
        aria-label="Live Service Dependency and Attack-Path Graph"
      >
        <defs>
          <marker id="arrow-normal" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b" />
          </marker>
          <marker id="arrow-attack" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#fb7185" />
          </marker>
          <marker id="arrow-focus" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8" />
          </marker>
        </defs>

        {columns.map((c) => (
          <text
            key={c.title}
            x={c.x}
            y={24}
            textAnchor="middle"
            fill="#94a3b8"
            fontSize="11"
            fontWeight="700"
            fontFamily="monospace"
          >
            {c.title}
          </text>
        ))}

        {edges.map((e) => {
          const s = pos[e.source_id];
          const t = pos[e.target_id];
          if (!s || !t) return null;
          return <TopologyEdgePath key={e.id} edge={e} s={s} t={t} blastHighlight={blastHighlight} />;
        })}

        {activeNodes.map((n) => {
          const p = pos[n.id];
          if (!p) return null;
          return (
            <TopologyNodeBox
              key={n.id}
              node={n}
              pos={p}
              isSelected={focusedNodeId === n.id}
              isHighlighted={!blastHighlight || blastHighlight.allHighlightedNodes.has(n.id)}
              onToggleFocus={onToggleFocus}
              onSelectApp={onSelectApp}
            />
          );
        })}
      </svg>
    </div>
  );
}
