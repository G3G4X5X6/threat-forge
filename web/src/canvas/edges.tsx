import {
  BaseEdge,
  EdgeLabelRenderer,
  getBezierPath,
  MarkerType,
  Position,
  useReactFlow,
  useUpdateNodeInternals,
  type ConnectionLineComponentProps,
  type Edge,
  type EdgeProps,
  type EdgeTypes,
} from "@xyflow/react";
import { useEffect, useRef, useState, type CSSProperties, type MouseEvent as ReactMouseEvent, type PointerEvent as ReactPointerEvent } from "react";
import { connectStartRef, connectPointerLastRef, endpointDragRef, useCanvasSheet } from "./canvas-context";
import {
  closestPointOnRect,
  graphNodeRect,
  handleIdFromPoint,
  insertWaypoint,
  labelAlongForPoint,
  normalizeLabelAlong,
  normalizeWaypoints,
  parseFlowHandle,
  pointAlongChain,
  pointFromHandle,
  shouldRemoveWaypoint,
  snapPoint,
  smoothFlowPath,
  type FlowHandleSide,
  type FlowLabelAlong,
  type FlowWaypoint,
  type IssueMark,
  type OverlayMark,
} from "./graph";

export type FlowEdgeData = {
  /** Protocol/detail line, shown beside the name box rather than inside it. */
  protocol?: string;
  authentication_json?: string;
  encryption_json?: string;
  overlay?: OverlayMark;
  issue?: IssueMark;
  crosses?: boolean;
  /** Arc-length position of the name box on its own line; `null` clears it. */
  label_along?: FlowLabelAlong | null;
  waypoints?: FlowWaypoint[];
};

export type FlowEdge = Edge<FlowEdgeData, "flow">;

const SIDE_POSITION: Record<FlowHandleSide, Position> = {
  top: Position.Top,
  right: Position.Right,
  bottom: Position.Bottom,
  left: Position.Left,
};

export function FlowConnectionLine({
  fromX,
  fromY,
  fromPosition,
  toX,
  toY,
  fromNode,
  toNode,
  pointer,
}: ConnectionLineComponentProps) {
  const start = connectStartRef.current;
  const live = connectPointerLastRef.current ?? pointer ?? { x: toX, y: toY };
  const fromRect = fromNode ? graphNodeRect(fromNode) : null;
  const from = fromRect
    ? closestPointOnRect(fromRect, start?.x ?? fromX, start?.y ?? fromY)
    : { x: fromX, y: fromY, side: "right" as const };
  const toRect = toNode ? graphNodeRect(toNode) : null;
  const to = toRect ? closestPointOnRect(toRect, live.x, live.y) : { x: live.x, y: live.y, side: "left" as const };
  const [path] = getBezierPath({
    sourceX: from.x,
    sourceY: from.y,
    targetX: to.x,
    targetY: to.y,
    sourcePosition: SIDE_POSITION[from.side] ?? fromPosition,
    targetPosition: SIDE_POSITION[to.side] ?? Position.Left,
  });
  return <path d={path} className="flow-connection-line" fill="none" />;
}

export function FlowEdgeView({
  id,
  source,
  target,
  sourceHandleId,
  targetHandleId,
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
  const { locked, persistView, setEndpointDragging } = useCanvasSheet();
  const { setEdges, setNodes, screenToFlowPosition, getEdges, getNode, getInternalNode } = useReactFlow();
  const updateNodeInternals = useUpdateNodeInternals();
  const dragCleanup = useRef<(() => void) | null>(null);
  const labelMoved = useRef(false);
  const [liveEnds, setLiveEnds] = useState<{ source?: FlowWaypoint; target?: FlowWaypoint }>({});
  const [hovered, setHovered] = useState(false);
  // Prefer live (possibly unsnapped) points from edge.data while dragging.
  const liveWaypoints: FlowWaypoint[] = Array.isArray(data?.waypoints)
    ? data.waypoints.filter(
        (row): row is FlowWaypoint =>
          Boolean(row) && Number.isFinite(row.x) && Number.isFinite(row.y),
      )
    : [];
  const sourceNode = getInternalNode(source) ?? getNode(source);
  const targetNode = getInternalNode(target) ?? getNode(target);
  const sourceRect = sourceNode ? graphNodeRect(sourceNode) : null;
  const targetRect = targetNode ? graphNodeRect(targetNode) : null;
  const sourceParsed = parseFlowHandle(sourceHandleId);
  const targetParsed = parseFlowHandle(targetHandleId);
  const origin =
    liveEnds.source ??
    (sourceRect && sourceParsed ? pointFromHandle(sourceRect, sourceParsed) : { x: sourceX, y: sourceY });
  const dest =
    liveEnds.target ??
    (targetRect && targetParsed ? pointFromHandle(targetRect, targetParsed) : { x: targetX, y: targetY });
  const chain: FlowWaypoint[] = [origin, ...liveWaypoints, dest];

  let path: string;
  let labelX: number;
  let labelY: number;
  if (liveWaypoints.length === 0) {
    [path, labelX, labelY] = getBezierPath({
      sourceX: origin.x,
      sourceY: origin.y,
      targetX: dest.x,
      targetY: dest.y,
      sourcePosition: sourceParsed ? SIDE_POSITION[sourceParsed.side] : sourcePosition,
      targetPosition: targetParsed ? SIDE_POSITION[targetParsed.side] : targetPosition,
    });
  } else {
    const smooth = smoothFlowPath(chain);
    path = smooth.path;
    labelX = smooth.label.x;
    labelY = smooth.label.y;
  }

  const crosses = Boolean(data?.crosses);
  const name = typeof label === "string" ? label : "";
  const protocol = data?.protocol ?? "";
  // A hand-placed name slides along the flow's own polyline, so it can never
  // drift off the line it names; without one it sits on the path midpoint.
  const storedAlong = normalizeLabelAlong(data?.label_along);
  const moved = storedAlong !== undefined;
  const labelPos = moved ? pointAlongChain(chain, storedAlong) : { x: labelX, y: labelY };
  const showHandles = Boolean((selected || hovered || liveEnds.source || liveEnds.target) && !locked);

  useEffect(
    () => () => {
      if (!endpointDragRef.current) dragCleanup.current?.();
    },
    [],
  );

  const selectThis = (event?: { stopPropagation: () => void }) => {
    event?.stopPropagation();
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

  /** `null` clears the position back onto the path midpoint; a number slides the box along the line. */
  const applyLabelAlong = (along: FlowLabelAlong | null, commit: boolean) => {
    const nextEdges = getEdges().map((edge) =>
      edge.id === id ? { ...edge, data: { ...edge.data, label_along: along } } : edge,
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

  const onLabelPointerDown = (event: ReactPointerEvent) => {
    if (locked || event.button !== 0) return;
    // The box must not double as a waypoint insert or a pane pan.
    event.stopPropagation();
    event.preventDefault();
    selectThis();

    const start = screenToFlowPosition({ x: event.clientX, y: event.clientY });

    const alongFor = (clientX: number, clientY: number): FlowLabelAlong =>
      labelAlongForPoint(chain, screenToFlowPosition({ x: clientX, y: clientY }));

    const onMove = (move: PointerEvent) => {
      if (move.pointerId !== event.pointerId) return;
      const p = screenToFlowPosition({ x: move.clientX, y: move.clientY });
      // A press that never travels is a click-to-select, not a label move.
      if (Math.abs(p.x - start.x) < 2 && Math.abs(p.y - start.y) < 2) return;
      move.preventDefault();
      labelMoved.current = true;
      applyLabelAlong(alongFor(move.clientX, move.clientY), false);
    };

    const onUp = (up: PointerEvent) => {
      if (up.pointerId !== event.pointerId) return;
      dragCleanup.current?.();
      dragCleanup.current = null;
      const p = screenToFlowPosition({ x: up.clientX, y: up.clientY });
      if (Math.abs(p.x - start.x) < 2 && Math.abs(p.y - start.y) < 2) return;
      labelMoved.current = true;
      applyLabelAlong(alongFor(up.clientX, up.clientY), true);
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

  const resetLabel = (event?: { stopPropagation: () => void; preventDefault: () => void }) => {
    if (locked || !labelMoved.current) return;
    event?.stopPropagation();
    event?.preventDefault();
    labelMoved.current = false;
    applyLabelAlong(null, true);
  };

  const onHandlePointerDown = (
    event: ReactPointerEvent,
    index: number | "ghost",
    insertAt?: number,
  ) => {
    if (locked) return;
    event.stopPropagation();
    event.preventDefault();

    const startSource = origin;
    const startTarget = dest;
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

      if (shouldRemoveWaypoint(snapped, startSource, startTarget)) {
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

  const onEndpointPointerDown = (event: ReactPointerEvent, which: "source" | "target") => {
    if (locked) return;
    event.stopPropagation();
    event.preventDefault();
    event.nativeEvent.stopImmediatePropagation();
    const nodeId = which === "source" ? source : target;
    endpointDragRef.current = true;
    setEndpointDragging(true);

    const nodeRect = () => {
      const node = getInternalNode(nodeId) ?? getNode(nodeId);
      return node ? graphNodeRect(node) : null;
    };

    const pending = {
      handleId: which === "source" ? String(sourceHandleId ?? "") : String(targetHandleId ?? ""),
      live: which === "source" ? origin : dest,
    };

    const preview = (clientX: number, clientY: number) => {
      const rect = nodeRect();
      if (!rect) return;
      const p = screenToFlowPosition({ x: clientX, y: clientY });
      const closest = closestPointOnRect(rect, p.x, p.y);
      pending.handleId = handleIdFromPoint(rect, p.x, p.y);
      pending.live = closest;
      setLiveEnds((prev) => ({ ...prev, [which]: closest }));
    };

    preview(event.clientX, event.clientY);

    const finish = (clientX: number, clientY: number) => {
      dragCleanup.current?.();
      dragCleanup.current = null;
      preview(clientX, clientY);
      const handleId = pending.handleId;
      const nextEdges = getEdges().map((edge) =>
        edge.id === id
          ? {
              ...edge,
              sourceHandle: which === "source" ? handleId : edge.sourceHandle,
              targetHandle: which === "target" ? handleId : edge.targetHandle,
            }
          : edge,
      );
      setEdges(nextEdges);
      persistView({ edges: nextEdges });
      updateNodeInternals(nodeId);
      setLiveEnds((prev) => ({ ...prev, [which]: undefined }));
      endpointDragRef.current = false;
      setEndpointDragging(false);
    };

    const onMove = (move: PointerEvent) => {
      move.preventDefault();
      preview(move.clientX, move.clientY);
    };
    const onUp = (up: PointerEvent) => finish(up.clientX, up.clientY);

    dragCleanup.current?.();
    window.addEventListener("pointermove", onMove, true);
    window.addEventListener("pointerup", onUp, true);
    dragCleanup.current = () => {
      window.removeEventListener("pointermove", onMove, true);
      window.removeEventListener("pointerup", onUp, true);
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
        className="flow-edge-hit"
        onDoubleClick={onPathDoubleClick}
        onMouseEnter={() => setHovered(true)}
        onMouseLeave={() => setHovered(false)}
      />
      <EdgeLabelRenderer>
        {name ? (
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
            style={
              {
                "--edge-label-x": `${labelPos.x}px`,
                "--edge-label-y": `${labelPos.y}px`,
              } as CSSProperties
            }
            onPointerDown={onLabelPointerDown}
            onDoubleClick={resetLabel}
            onKeyDown={(event) => {
              if (event.key === "Enter" || event.key === " ") {
                event.preventDefault();
                selectThis();
                return;
              }
              if (event.key === "Delete" || event.key === "Backspace") resetLabel(event);
            }}
            role="button"
            tabIndex={0}
            title={
              moved
                ? `${name} data flow. Drag along the line to move the name; double-click or Delete to put it back.`
                : `${name} data flow. Drag along the line to move the name.`
            }
            aria-label={`${name} data flow${protocol ? `, protocol ${protocol}` : ""}`}
            aria-pressed={selected}
          >
            <span className="flow-edge-label-name">{name || protocol}</span>
            {/* A flow with no name shows its protocol in the box, so repeating it here would be noise. */}
            {protocol && name && name !== protocol ? (
              <span className="flow-edge-label-protocol">{protocol}</span>
            ) : null}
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
              title="Drag to move this bend"
              onPointerDown={(event) => onHandlePointerDown(event, index)}
            />
          ))}
        {showHandles ? (
          <>
            <div
              className="flow-endpoint nodrag nopan nowheel"
              draggable={false}
              style={{ transform: `translate(${origin.x}px, ${origin.y}px)` }}
              title="Drag along the stamp edge"
              aria-label="Move source endpoint"
              onMouseDown={(event) => {
                event.stopPropagation();
                event.preventDefault();
              }}
              onPointerDown={(event) => onEndpointPointerDown(event, "source")}
            />
            <div
              className="flow-endpoint nodrag nopan nowheel"
              draggable={false}
              style={{ transform: `translate(${dest.x}px, ${dest.y}px)` }}
              title="Drag along the stamp edge"
              aria-label="Move target endpoint"
              onMouseDown={(event) => {
                event.stopPropagation();
                event.preventDefault();
              }}
              onPointerDown={(event) => onEndpointPointerDown(event, "target")}
            />
          </>
        ) : null}
      </EdgeLabelRenderer>
    </>
  );
}

export const edgeTypes = { flow: FlowEdgeView } satisfies EdgeTypes;

export function flowMarker(color: string) {
  return { type: MarkerType.ArrowClosed, width: 16, height: 16, color };
}
