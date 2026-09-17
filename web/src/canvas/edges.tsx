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
  polylineLabelPoint,
  polylinePath,
  shouldRemoveWaypoint,
  snapPoint,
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
  const { setEdges, setNodes, screenToFlowPosition } = useReactFlow();
  const dragCleanup = useRef<(() => void) | null>(null);
  const waypoints = normalizeWaypoints(data?.waypoints) ?? [];
  const chain: FlowWaypoint[] = [
    { x: sourceX, y: sourceY },
    ...waypoints,
    { x: targetX, y: targetY },
  ];

  let path: string;
  let labelX: number;
  let labelY: number;
  if (waypoints.length === 0) {
    [path, labelX, labelY] = getBezierPath({
      sourceX,
      sourceY,
      targetX,
      targetY,
      sourcePosition,
      targetPosition,
    });
  } else {
    path = polylinePath(chain);
    const mid = polylineLabelPoint(chain);
    labelX = mid.x;
    labelY = mid.y;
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

  const updateWaypoints = (next: FlowWaypoint[] | undefined) => {
    // Persist contract: explicit [] (not missing/undefined) clears properties_json.waypoints.
    const stored = next ?? [];
    setEdges((edges) =>
      edges.map((edge) =>
        edge.id === id
          ? { ...edge, data: { ...edge.data, waypoints: stored } }
          : edge,
      ),
    );
  };

  const onPathDoubleClick = (event: ReactMouseEvent) => {
    if (locked) return;
    event.stopPropagation();
    const p = screenToFlowPosition({ x: event.clientX, y: event.clientY });
    const snapped = snapPoint(p.x, p.y);
    const nextChain = insertWaypoint(chain, snapped);
    const inner = nextChain.slice(1, -1);
    updateWaypoints(normalizeWaypoints(inner));
    persistView();
  };

  const onHandlePointerDown = (event: ReactPointerEvent, index: number | "ghost") => {
    if (locked) return;
    event.stopPropagation();
    event.preventDefault();

    const source = { x: sourceX, y: sourceY };
    const target = { x: targetX, y: targetY };

    const onMove = (move: PointerEvent) => {
      const p = screenToFlowPosition({ x: move.clientX, y: move.clientY });
      const snapped = snapPoint(p.x, p.y);
      if (index === "ghost") {
        updateWaypoints([snapped]);
        return;
      }
      setEdges((edges) =>
        edges.map((edge) => {
          if (edge.id !== id) return edge;
          const current = normalizeWaypoints(edge.data?.waypoints) ?? [];
          const next = [...current];
          if (index < 0 || index >= next.length) return edge;
          next[index] = snapped;
          return { ...edge, data: { ...edge.data, waypoints: next } };
        }),
      );
    };

    const onUp = (up: PointerEvent) => {
      dragCleanup.current?.();
      dragCleanup.current = null;
      const p = screenToFlowPosition({ x: up.clientX, y: up.clientY });
      const snapped = snapPoint(p.x, p.y);
      if (shouldRemoveWaypoint(snapped, source, target)) {
        if (index === "ghost") {
          updateWaypoints([]);
        } else {
          setEdges((edges) =>
            edges.map((edge) => {
              if (edge.id !== id) return edge;
              const current = normalizeWaypoints(edge.data?.waypoints) ?? [];
              const next = current.filter((_, i) => i !== index);
              return { ...edge, data: { ...edge.data, waypoints: normalizeWaypoints(next) ?? [] } };
            }),
          );
        }
      }
      persistView();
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
        {showHandles && waypoints.length === 0 ? (
          <div
            className="flow-waypoint flow-waypoint-ghost nodrag nopan"
            style={{ transform: `translate(${labelX}px, ${labelY}px)` }}
            onPointerDown={(event) => onHandlePointerDown(event, "ghost")}
          />
        ) : null}
        {showHandles &&
          waypoints.map((point, index) => (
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
