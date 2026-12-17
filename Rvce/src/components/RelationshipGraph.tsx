import { useMemo, useState } from 'react';
import type { ForensicEvent, GraphEdge, GraphNode } from '../types/forensics';

interface RelationshipGraphProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  events: ForensicEvent[];
  selectedUser?: string | null;
  onSelectSuspect?: (actorUser: string) => void;
}

interface PositionedNode extends GraphNode {
  x: number;
  y: number;
}

const COLUMN_X: Record<GraphNode['kind'], number> = {
  suspect: 130,
  ip: 420,
  asset: 740,
  external: 740,
};

export function RelationshipGraph({
  nodes,
  edges,
  events,
  selectedUser,
  onSelectSuspect,
}: RelationshipGraphProps) {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const positioned = useMemo(() => {
    const groups: Record<GraphNode['kind'], GraphNode[]> = {
      suspect: [],
      ip: [],
      asset: [],
      external: [],
    };
    for (const n of nodes) {
      groups[n.kind].push(n);
    }

    const result = new Map<string, PositionedNode>();
    const colSuspects = groups.suspect;
    const colIps = groups.ip;
    const colTargets = [...groups.asset, ...groups.external];

    const placeColumn = (list: GraphNode[], x: number, height: number) => {
      const step = height / Math.max(list.length + 1, 2);
      list.forEach((node, idx) => {
        result.set(node.id, {
          ...node,
          x,
          y: Math.round(step * (idx + 1)),
        });
      });
    };

    const canvasHeight = Math.max(360, Math.max(colSuspects.length, colIps.length, colTargets.length) * 76);
    placeColumn(colSuspects, COLUMN_X.suspect, canvasHeight);
    placeColumn(colIps, COLUMN_X.ip, canvasHeight);
    placeColumn(colTargets, COLUMN_X.asset, canvasHeight);

    return { map: result, height: canvasHeight };
  }, [nodes]);

  const activeNodeId =
    selectedNodeId ?? (selectedUser ? `user:${selectedUser}` : null);

  const connectedEdges = useMemo(() => {
    if (!activeNodeId) return edges;
    return edges.filter((e) => e.source === activeNodeId || e.target === activeNodeId);
  }, [edges, activeNodeId]);

  const connectedEventIds = useMemo(() => {
    const ids = new Set<string>();
    for (const edge of connectedEdges) {
      for (const id of edge.event_ids) ids.add(id);
    }
    return ids;
  }, [connectedEdges]);

  const inspectedEvents = useMemo(
    () => events.filter((e) => connectedEventIds.has(e.event_id)).slice(0, 6),
    [events, connectedEventIds]
  );

  if (nodes.length === 0) {
    return (
      <div className="flex h-72 items-center justify-center border border-dashed border-[#CBD5E1] rounded-lg text-sm text-[#64748B]">
        No correlated entity relationships in current dataset.
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-[#64748B]">
        <div className="flex flex-wrap items-center gap-4">
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-2.5 w-2.5 rounded-xs bg-[#1D4ED8]" />
            Employee Suspect
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-2.5 w-2.5 rounded-xs bg-[#D97706]" />
            Source IP / Session
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-2.5 w-2.5 rounded-xs bg-[#0F766E]" />
            Sales Asset
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-2.5 w-2.5 rounded-xs bg-[#DC2626]" />
            External Drop / Recipient
          </span>
        </div>
        {activeNodeId && (
          <button
            type="button"
            onClick={() => setSelectedNodeId(null)}
            className="text-xs font-medium text-[#1D4ED8] hover:underline"
          >
            Clear selection
          </button>
        )}
      </div>

      <div className="overflow-x-auto border border-[#E2E8F0] rounded-lg bg-[#F8FAFC]">
        <svg
          viewBox={`0 0 900 ${positioned.height}`}
          className="w-full min-w-[720px]"
          role="img"
          aria-label="Entity relationship graph linking suspects, source IPs, confidential sales assets, and external destinations"
        >
          {/* Column guides */}
          <text x="130" y="24" textAnchor="middle" className="fill-[#64748B] text-[11px] font-medium">
            Employees
          </text>
          <text x="420" y="24" textAnchor="middle" className="fill-[#64748B] text-[11px] font-medium">
            IP / Network Nodes
          </text>
          <text x="740" y="24" textAnchor="middle" className="fill-[#64748B] text-[11px] font-medium">
            Assets & External Targets
          </text>

          {/* Edges */}
          {edges.map((edge) => {
            const src = positioned.map.get(edge.source);
            const dst = positioned.map.get(edge.target);
            if (!src || !dst) return null;
            const isHighlighted =
              !activeNodeId || edge.source === activeNodeId || edge.target === activeNodeId;
            const midX = (src.x + dst.x) / 2;
            const d = `M ${src.x + 88} ${src.y} C ${midX} ${src.y}, ${midX} ${dst.y}, ${dst.x - 88} ${dst.y}`;

            return (
              <g key={edge.id} opacity={isHighlighted ? 1 : 0.18}>
                <path
                  d={d}
                  fill="none"
                  stroke={dst.kind === 'external' ? '#DC2626' : '#64748B'}
                  strokeWidth={Math.min(3.5, 1.2 + edge.weight * 0.5)}
                />
                {isHighlighted && (
                  <text
                    x={midX}
                    y={(src.y + dst.y) / 2 - 5}
                    textAnchor="middle"
                    className="fill-[#475569] text-[10px] font-mono"
                  >
                    {edge.relation} ({edge.weight})
                  </text>
                )}
              </g>
            );
          })}

          {/* Nodes */}
          {Array.from(positioned.map.values()).map((node) => {
            const isSelected = activeNodeId === node.id;
            const isRelated =
              !activeNodeId ||
              isSelected ||
              edges.some(
                (e) =>
                  (e.source === activeNodeId && e.target === node.id) ||
                  (e.target === activeNodeId && e.source === node.id)
              );

            const accentColor =
              node.kind === 'suspect'
                ? '#1D4ED8'
                : node.kind === 'ip'
                  ? '#D97706'
                  : node.kind === 'external'
                    ? '#DC2626'
                    : '#0F766E';

            return (
              <g
                key={node.id}
                transform={`translate(${node.x - 88}, ${node.y - 24})`}
                className="cursor-pointer"
                opacity={isRelated ? 1 : 0.28}
                onClick={() => {
                  setSelectedNodeId(node.id);
                  if (node.kind === 'suspect' && onSelectSuspect) {
                    onSelectSuspect(node.id.replace('user:', ''));
                  }
                }}
              >
                <rect
                  width="176"
                  height="48"
                  rx="6"
                  fill="#FFFFFF"
                  stroke={isSelected ? accentColor : '#CBD5E1'}
                  strokeWidth={isSelected ? 2 : 1}
                />
                <rect x="0" y="0" width="176" height="3" rx="1" fill={accentColor} />
                <text x="10" y="21" className="fill-[#0F172A] text-[12px] font-semibold">
                  {node.label.length > 22 ? `${node.label.slice(0, 21)}…` : node.label}
                </text>
                <text x="10" y="37" className="fill-[#64748B] text-[10px]">
                  {node.subtitle.length > 27 ? `${node.subtitle.slice(0, 26)}…` : node.subtitle}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {activeNodeId && inspectedEvents.length > 0 && (
        <div className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-4">
          <div className="mb-2 flex items-center justify-between">
            <h4 className="text-xs font-semibold text-[#0F172A]">
              Linked Evidence for Selected Entity
            </h4>
            <span className="font-mono text-xs tabular-nums text-[#64748B]">
              Showing {inspectedEvents.length} correlated events
            </span>
          </div>
          <div className="divide-y divide-[#E2E8F0]">
            {inspectedEvents.map((evt) => (
              <div key={evt.event_id} className="flex flex-wrap items-center justify-between gap-2 py-2 text-xs">
                <div className="flex items-center gap-2 min-w-0">
                  <span className="font-mono font-medium text-[#1D4ED8]">{evt.event_id}</span>
                  <span className="text-[#94A3B8]">·</span>
                  <span className="font-mono text-[#475569]">{evt.timestamp.slice(11, 19)} UTC</span>
                  <span className="text-[#94A3B8]">·</span>
                  <span className="truncate text-[#0F172A]">{evt.payload.summary}</span>
                </div>
                <span className="font-mono text-[#64748B] shrink-0">{evt.target_resource}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
