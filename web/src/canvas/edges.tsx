import {
  BaseEdge,
  EdgeLabelRenderer,
  getBezierPath,
  MarkerType,
  useReactFlow,
  type Edge,
  type EdgeProps,
  type EdgeTypes,
} from "@xyflow/react";
import { useEffect, useRef, type MouseEvent as ReactMouseEvent, type PointerEvent as ReactPointerEvent } from "react";
import { useCanvasSheet } from "./canvas-context";
import {
  insertWaypoint,
  normalizeWaypoints,
  shouldRemoveWaypoint,
  snapPoint,
  smoothFlowPath,
  type FlowWaypoint,
  type IssueMark,
  type OverlayMark,
} from "./graph";

export type FlowEdgeData = {
  authentication_json?: string;
  encryption_json?: string;
  overlay?: OverlayMark;
  issue?: IssueMark;
  crosses?: boolean;
  waypoints?: FlowWaypoint[];
};

export type FlowEdge = Edge<FlowEdgeData, "flow">;

export function FlowEdgeView({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  style,
  markerEnd,
  label,
  data,
  selected,
}: EdgeProps<FlowEdge>) {
  const { locked, persistView } = useCanvasSheet();
  const { setEdges, setNodes, screenToFlowPosition, getEdges } = useReactFlow();
  const dragCleanup = useRef<(() => void) | null>(null);
  // Prefer live (possibly unsnapped) points from edge.data while dragging.
  const liveWaypoints: FlowWaypoint[] = Array.isArray(data?.waypoints)
    ? data.waypoints.filter(
        (row): row is FlowWaypoint =>
          Boolean(row) && Number.isFinite(row.x) && Number.isFinite(row.y),
      )
    : [];
  const chain: FlowWaypoint[] = [
    { x: sourceX, y: sourceY },
    ...liveWaypoints,
    { x: targetX, y: targetY },
  ];

  let path: string;
  let labelX: number;
  let labelY: number;
  if (liveWaypoints.length === 0) {
    [path, labelX, labelY] = getBezierPath({
      sourceX,
      sourceY,
      targetX,
      targetY,
      sourcePosition,
      targetPosition,
    });
  } else {
    const smooth = smoothFlowPath(chain);
    path = smooth.path;
    labelX = smooth.label.x;
    labelY = smooth.label.y;
  }

  const crosses = Boolean(data?.crosses);
  const protocol = typeof label === "string" ? label : "";
  const showHandles = Boolean(selected) && !locked;

  useEffect(
    () => () => {
      dragCleanup.current?.();
    },
    [],
  );

  const selectThis = (event: ReactMouseEvent) => {
    event.stopPropagation();
    setNodes((nodes) => nodes.map((node) => ({ ...node, selected: false })));
    setEdges((edges) => edges.map((edge) => ({ ...edge, selected: edge.id === id })));
  };

  const applyWaypoints = (stored: FlowWaypoint[], commit: boolean) => {
    const nextEdges = getEdges().map((edge) =>
      edge.id === id ? { ...edge, data: { ...edge.data, waypoints: stored } } : edge,
    );
    setEdges(nextEdges);
    if (commit) persistView({ edges: nextEdges });
  };

  const onPathDoubleClick = (event: ReactMouseEvent) => {
    if (locked) return;
    event.stopPropagation();
    event.preventDefault();
    const p = screenToFlowPosition({ x: event.clientX, y: event.clientY });
    const snapped = snapPoint(p.x, p.y);
    const nextChain = insertWaypoint(chain, snapped);
    const inner = nextChain.slice(1, -1);
    applyWaypoints(normalizeWaypoints(inner) ?? inner.map((pt) => snapPoint(pt.x, pt.y)), true);
  };

  const onHandlePointerDown = (
    event: ReactPointerEvent,
    index: number | "ghost",
    insertAt?: number,
  ) => {
    if (locked) return;
    event.stopPropagation();
    event.preventDefault();

    const source = { x: sourceX, y: sourceY };
    const target = { x: targetX, y: targetY };
    const startWaypoints = [...liveWaypoints];

    const onMove = (move: PointerEvent) => {
      const p = screenToFlowPosition({ x: move.clientX, y: move.clientY });
      // Live follow the pointer (no snap) so the curve tracks the drag trajectory.
      const live = { x: p.x, y: p.y };
      if (index === "ghost") {
        if (typeof insertAt === "number") {
          const next = [...startWaypoints];
          next.splice(insertAt, 0, live);
          applyWaypoints(next, false);
        } else {
          applyWaypoints([live], false);
        }
        return;
      }
      const next = [...startWaypoints];
      if (index < 0 || index >= next.length) return;
      next[index] = live;
      applyWaypoints(next, false);
    };

    const onUp = (up: PointerEvent) => {
      dragCleanup.current?.();
      dragCleanup.current = null;
      const p = screenToFlowPosition({ x: up.clientX, y: up.clientY });
      const snapped = snapPoint(p.x, p.y);
      let next: FlowWaypoint[];

      if (index === "ghost") {
        if (typeof insertAt === "number") {
          next = [...startWaypoints];
          next.splice(insertAt, 0, snapped);
        } else {
          next = [snapped];
        }
      } else {
        next = [...startWaypoints];
        if (index >= 0 && index < next.length) next[index] = snapped;
      }

      if (shouldRemoveWaypoint(snapped, source, target)) {
        if (index === "ghost" && typeof insertAt !== "number") {
          next = [];
        } else if (index === "ghost" && typeof insertAt === "number") {
          next = [...startWaypoints];
        } else if (typeof index === "number") {
          next = next.filter((_, i) => i !== index);
        }
      }

      applyWaypoints(normalizeWaypoints(next) ?? [], true);
    };

    dragCleanup.current?.();
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onUp);
    dragCleanup.current = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
    };
  };

  // One ghost per segment so additional bends can be pulled out without relying only on double-click.
  const segmentGhosts =
    showHandles && chain.length >= 2
      ? chain.slice(0, -1).map((from, i) => {
          const to = chain[i + 1]!;
          return {
            key: `${id}-seg-${i}`,
            x: (from.x + to.x) / 2,
            y: (from.y + to.y) / 2,
            insertAt: i,
          };
        })
      : [];

  return (
    <>
      <BaseEdge id={id} path={path} markerEnd={markerEnd} style={style} interactionWidth={24} />
      <path
        d={path}
        fill="none"
        stroke="transparent"
        strokeWidth={24}
        className="flow-edge-hit"
        onDoubleClick={onPathDoubleClick}
      />
      <EdgeLabelRenderer>
        {protocol ? (
          <div
            className={[
              "flow-edge-label",
              "nodrag",
              "nopan",
              crosses ? "flow-edge-crossing" : "",
              data?.overlay ? `flow-edge-mark flow-edge-mark-${data.overlay.severity}` : "",
              data?.issue ? "flow-edge-issue" : "",
              selected ? "flow-edge-selected" : "",
            ]
              .filter(Boolean)
              .join(" ")}
            style={{
              transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)`,
            }}
            onMouseDown={selectThis}
            onClick={selectThis}
            role="button"
            tabIndex={0}
            aria-label={`${protocol} data flow`}
          >
            {protocol}
          </div>
        ) : null}
        {showHandles &&
          segmentGhosts.map((ghost) => (
            <div
              key={ghost.key}
              className="flow-waypoint flow-waypoint-ghost nodrag nopan"
              style={{ transform: `translate(${ghost.x}px, ${ghost.y}px)` }}
              title="Drag to add a bend"
              onPointerDown={(event) => onHandlePointerDown(event, "ghost", ghost.insertAt)}
            />
          ))}
        {showHandles &&
          liveWaypoints.map((point, index) => (
            <div
              key={`${id}-waypoint-${index}`}
              className="flow-waypoint nodrag nopan"
              style={{ transform: `translate(${point.x}px, ${point.y}px)` }}
              onPointerDown={(event) => onHandlePointerDown(event, index)}
            />
          ))}
      </EdgeLabelRenderer>
    </>
  );
}

export const edgeTypes = { flow: FlowEdgeView } satisfies EdgeTypes;

export function flowMarker(color: string) {
  return { type: MarkerType.ArrowClosed, width: 16, height: 16, color };
}
