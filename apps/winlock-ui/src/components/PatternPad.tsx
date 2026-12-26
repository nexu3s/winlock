import React, { useMemo, useRef, useState } from "react";
import { usePreferences } from "../i18n";
import type { PatternGridSize } from "../types/ipc";

interface PatternPadProps {
  grid: PatternGridSize;
  nodes: number[];
  onChange: (nodes: number[]) => void;
  onComplete?: (nodes: number[]) => void;
  stealth?: boolean;
  disabled?: boolean;
  sizePx?: number;
}

export function gridDim(grid: PatternGridSize): number {
  switch (grid) {
    case "grid3x3":
      return 3;
    case "grid4x4":
      return 4;
    case "grid5x5":
      return 5;
  }
}

export const PatternPad: React.FC<PatternPadProps> = ({
  grid,
  nodes,
  onChange,
  onComplete,
  stealth = false,
  disabled = false,
  sizePx = 240,
}) => {
  const { t } = usePreferences();
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [drawing, setDrawing] = useState(false);
  const [pointerPos, setPointerPos] = useState<{ x: number; y: number } | null>(
    null
  );
  const activeNodesRef = useRef<number[]>(nodes);
  activeNodesRef.current = nodes;

  const dim = gridDim(grid);

  const coords = useMemo(() => {
    const pad = sizePx * 0.16;
    const span = sizePx - pad * 2;
    const step = dim > 1 ? span / (dim - 1) : 0;
    const list: Array<{ index: number; x: number; y: number }> = [];
    for (let r = 0; r < dim; r++) {
      for (let c = 0; c < dim; c++) {
        list.push({
          index: r * dim + c,
          x: pad + c * step,
          y: pad + r * step,
        });
      }
    }
    return list;
  }, [dim, sizePx]);

  const hitRadius = dim === 5 ? 16 : dim === 4 ? 19 : 24;

  const getLocalPoint = (e: React.PointerEvent<SVGSVGElement>) => {
    const rect = svgRef.current?.getBoundingClientRect();
    if (!rect) return null;
    return {
      x: ((e.clientX - rect.left) / rect.width) * sizePx,
      y: ((e.clientY - rect.top) / rect.height) * sizePx,
    };
  };

  const tryHitNode = (pt: { x: number; y: number }, current: number[]) => {
    for (const node of coords) {
      if (current.includes(node.index)) continue;
      const dx = pt.x - node.x;
      const dy = pt.y - node.y;
      if (Math.hypot(dx, dy) <= hitRadius) {
        const next = [...current, node.index];
        activeNodesRef.current = next;
        onChange(next);
        return;
      }
    }
  };

  const handlePointerDown = (e: React.PointerEvent<SVGSVGElement>) => {
    if (disabled) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    const pt = getLocalPoint(e);
    if (!pt) return;
    setDrawing(true);
    setPointerPos(pt);
    activeNodesRef.current = [];
    onChange([]);
    tryHitNode(pt, []);
  };

  const handlePointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    if (!drawing || disabled) return;
    const pt = getLocalPoint(e);
    if (!pt) return;
    setPointerPos(pt);
    tryHitNode(pt, activeNodesRef.current);
  };

  const finishStroke = () => {
    if (!drawing) return;
    setDrawing(false);
    setPointerPos(null);
    if (activeNodesRef.current.length >= 4 && onComplete) {
      onComplete(activeNodesRef.current);
    }
  };

  const linePoints = nodes
    .map((idx) => coords[idx])
    .filter(Boolean)
    .map((c) => `${c.x},${c.y}`);

  if (!stealth && drawing && pointerPos && nodes.length > 0) {
    linePoints.push(`${pointerPos.x},${pointerPos.y}`);
  }

  return (
    <div className="flex flex-col items-center gap-2.5" dir="ltr">
      <svg
        ref={svgRef}
        width={sizePx}
        height={sizePx}
        viewBox={`0 0 ${sizePx} ${sizePx}`}
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={finishStroke}
        onPointerCancel={finishStroke}
        className="rounded-xl border touch-none select-none cursor-crosshair"
        style={{
          backgroundColor: "var(--bg-input)",
          borderColor: "var(--border-subtle)",
        }}
        role="application"
        aria-label="Pattern lock grid"
      >
        {!stealth && linePoints.length >= 2 && (
          <polyline
            points={linePoints.join(" ")}
            fill="none"
            stroke="var(--accent)"
            strokeWidth={3.5}
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        )}

        {coords.map((node) => {
          const selected = !stealth && nodes.includes(node.index);
          const dotRadius = dim === 5 ? 6 : 7.5;
          const ringRadius = dim === 5 ? 14 : 17;
          return (
            <g key={node.index}>
              {selected && (
                <circle
                  cx={node.x}
                  cy={node.y}
                  r={ringRadius}
                  fill="var(--accent-tint)"
                  stroke="var(--accent)"
                  strokeWidth={1.5}
                />
              )}
              <circle
                cx={node.x}
                cy={node.y}
                r={dotRadius}
                fill={selected ? "var(--accent)" : "var(--text-muted)"}
                opacity={selected ? 1 : 0.7}
              />
            </g>
          );
        })}
      </svg>

      <div className="flex items-center justify-between w-full max-w-[240px]">
        <span className="wl-sm tabular-nums" style={{ color: "var(--text-muted)" }}>
          {stealth
            ? t.overlay.stealthPatternHint
            : `${nodes.length} / ${dim * dim}`}
        </span>
        {nodes.length > 0 && (
          <button
            type="button"
            disabled={disabled}
            onClick={() => onChange([])}
            className="wl-sm font-medium cursor-pointer"
            style={{ color: "var(--accent-text)" }}
          >
            {t.common.clear}
          </button>
        )}
      </div>
    </div>
  );
};
