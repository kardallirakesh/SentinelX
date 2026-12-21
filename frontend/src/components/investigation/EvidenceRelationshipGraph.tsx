import { useState } from 'react';
import type {
  EvidenceGraphEdge,
  EvidenceGraphNode,
} from '../../types/incidents';

interface EvidenceRelationshipGraphProps {
  incidentId: string;
  nodes: EvidenceGraphNode[];
  edges: EvidenceGraphEdge[];
  confidencePercent: number;
}

const NODE_COLORS: Record<
  EvidenceGraphNode['tone'],
  { fill: string; stroke: string; text: string; tag: string }
> = {
  cyan: {
    fill: '#111722',
    stroke: '#66E6FF',
    text: '#F4F5FA',
    tag: '#66E6FF',
  },
  violet: {
    fill: '#111722',
    stroke: '#9B8CFF',
    text: '#E5DEFF',
    tag: '#9B8CFF',
  },
  critical: {
    fill: '#321018',
    stroke: '#FF5364',
    text: '#FFDAD6',
    tag: '#FF5364',
  },
  warning: {
    fill: '#2F200C',
    stroke: '#FFB85C',
    text: '#FFDF98',
    tag: '#FFB85C',
  },
  hub: {
    fill: '#1E1938',
    stroke: '#9B8CFF',
    text: '#F4F5FA',
    tag: '#F4F5FA',
  },
};

const EDGE_STROKES: Record<EvidenceGraphEdge['tone'], string> = {
  cyan: '#66E6FF',
  violet: '#9B8CFF',
  critical: '#FF5364',
  warning: '#FFB85C',
};

/**
 * Data-driven SVG neural evidence graph connecting source indicators, SSH/audit
 * telemetry, simulated AI correlation, and target hosts/actions.
 */
export function EvidenceRelationshipGraph({
  incidentId,
  nodes,
  edges,
  confidencePercent,
}: EvidenceRelationshipGraphProps) {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const nodeMap = new Map<string, EvidenceGraphNode>();
  for (const node of nodes) {
    nodeMap.set(node.id, node);
  }

  const inspectedNode =
    (selectedNodeId ? nodeMap.get(selectedNodeId) : undefined) ?? nodes[0];

  return (
    <div className="rounded-lg bg-background-secondary border border-outline p-gutter-lg flex flex-col justify-between gap-gutter-md">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="font-label text-label-lg text-on-surface">
            Evidence Relationship Graph
          </span>
          <span className="font-mono text-mono-sm px-2 py-0.5 rounded bg-surface border border-outline text-on-surface-muted">
            DEMO
          </span>
        </div>
        <span className="font-mono text-mono-sm text-secondary">
          {nodes.length} artifacts · {confidencePercent}% confidence
        </span>
      </div>

      <svg
        key={incidentId}
        viewBox="0 0 710 260"
        className="w-full h-[230px] sm:h-[250px] overflow-visible"
        role="img"
        aria-label={`Evidence relationship graph for ${incidentId}`}
      >
        <defs>
          <radialGradient id="sxAiGraphGlow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#9B8CFF" stopOpacity="0.22" />
            <stop offset="100%" stopColor="#9B8CFF" stopOpacity="0" />
          </radialGradient>
        </defs>

        <circle cx="380" cy="130" r="145" fill="url(#sxAiGraphGlow)" />

        {/* Edges */}
        {edges.map((edge) => {
          const from = nodeMap.get(edge.from);
          const to = nodeMap.get(edge.to);
          if (!from || !to) return null;

          const midX = (from.x + to.x) * 0.5;
          const d = `M${from.x} ${from.y} C${midX} ${from.y}, ${midX} ${to.y}, ${to.x} ${to.y}`;
          const isHypothesisEdge =
            from.classification === 'hypothesis' ||
            to.classification === 'hypothesis';

          return (
            <g key={edge.id}>
              <path
                d={d}
                fill="none"
                stroke={EDGE_STROKES[edge.tone]}
                strokeOpacity={isHypothesisEdge ? 0.65 : 0.78}
                strokeWidth="1.4"
                strokeDasharray={isHypothesisEdge ? '4 4' : undefined}
              />
              <text
                x={edge.labelX}
                y={edge.labelY}
                textAnchor="middle"
                fill="#8993A5"
                fontFamily="IBM Plex Mono, monospace"
                fontSize="10"
              >
                {edge.confidence.toFixed(2)}
              </text>
            </g>
          );
        })}

        {/* Interactive Nodes */}
        {nodes.map((node) => {
          const palette = NODE_COLORS[node.tone];
          const isSelected = inspectedNode?.id === node.id;
          const radius = node.tone === 'hub' ? 24 : 18;
          const labelYOffset = node.y < 110 ? -26 : 34;

          return (
            <g
              key={node.id}
              transform={`translate(${node.x}, ${node.y})`}
              className="cursor-pointer"
              role="button"
              tabIndex={0}
              aria-label={`Inspect node ${node.label}`}
              onClick={() => setSelectedNodeId(node.id)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  setSelectedNodeId(node.id);
                }
              }}
            >
              {isSelected && (
                <circle
                  r={radius + 6}
                  fill="none"
                  stroke={palette.stroke}
                  strokeOpacity="0.4"
                  strokeWidth="1.2"
                />
              )}
              <circle
                r={radius}
                fill={palette.fill}
                stroke={palette.stroke}
                strokeWidth={node.tone === 'hub' ? 1.8 : 1.4}
                strokeDasharray={
                  node.classification === 'hypothesis' && node.tone !== 'hub'
                    ? '3 3'
                    : undefined
                }
              />
              <text
                x="0"
                y="4"
                textAnchor="middle"
                fill={palette.tag}
                fontFamily="Inter, sans-serif"
                fontSize="10"
                fontWeight="600"
              >
                {node.shortTag}
              </text>
              <text
                x="0"
                y={node.tone === 'hub' ? 40 : labelYOffset}
                textAnchor="middle"
                fill={palette.text}
                fontFamily="IBM Plex Mono, monospace"
                fontSize="11"
              >
                {node.label}
              </text>
            </g>
          );
        })}
      </svg>

      {/* Node Inspection Footer */}
      {inspectedNode && (
        <div className="pt-3 border-t border-outline flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-mono-sm text-primary">
              {inspectedNode.label}
            </span>
            <span
              className={`font-label text-[11px] px-2 py-0.5 rounded-full ${
                inspectedNode.classification === 'confirmed'
                  ? 'bg-primary-container text-on-primary-container'
                  : 'bg-secondary-container text-on-secondary-container'
              }`}
            >
              {inspectedNode.classification === 'confirmed'
                ? 'Confirmed Telemetry'
                : 'Hypothesis / Inferred (Demo)'}
            </span>
          </div>
          <span className="font-body text-body-sm text-on-surface-muted">
            {inspectedNode.detail}
          </span>
        </div>
      )}
    </div>
  );
}
