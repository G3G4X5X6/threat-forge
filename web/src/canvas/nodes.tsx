import { Handle, NodeResizer, Position, useEdges, useUpdateNodeInternals, useReactFlow, type Node, type NodeProps, type NodeTypes } from "@xyflow/react";
import { useEffect, useRef, type CSSProperties, type MouseEvent as ReactMouseEvent, type PointerEvent as ReactPointerEvent } from "react";
import { useCanvasSheet } from "./canvas-context";
import {
  insertWaypoint,
  graphNodeRect,
  lineBoundaryPath,
  linePointsToSheet,
  normalizeLinePoints,
  parseFlowHandle,
  formatFlowHandle,
  polylineLabelPoint,
  dropLineBoundaryPoint,
  removeLineBoundaryVertex,
  sheetPointToLine,
  snapPoint,
  type FlowHandleSide,
  type FlowWaypoint,
  type OverlayMark,
  type IssueMark,
  type ParsedFlowHandle,
  type StrideBucket,
} from "./graph";

export type ElementData = {
  label: string;
  type: string;
  overlay?: OverlayMark;
  issue?: IssueMark;
  focused?: boolean;
  stride?: StrideBucket[];
};
export type BoundaryData = {
  label: string;
  shape?: "box" | "line";
  points?: FlowWaypoint[];
  show_label?: boolean;
};
export type ElementFlowNode = Node<ElementData, "element">;
export type BoundaryFlowNode = Node<BoundaryData, "boundary">;
export type CanvasNode = ElementFlowNode | BoundaryFlowNode;

const SIDE_HANDLES: Array<{ id: FlowHandleSide; position: Position }> = [
  { id: "top", position: Position.Top },
  { id: "right", position: Position.Right },
  { id: "bottom", position: Position.Bottom },
  { id: "left", position: Position.Left },
];

const SIDE_POSITION: Record<FlowHandleSide, Position> = {
  top: Position.Top,
  right: Position.Right,
  bottom: Position.Bottom,
  left: Position.Left,
};

function pinStyle(side: FlowHandleSide, offset: number): CSSProperties {
  const pct = `${offset * 100}%`;
  if (side === "top" || side === "bottom") return { left: pct };
  return { top: pct };
}

function kindLabel(type: string) {
  return type.replaceAll("_", " ");
}

/**
 * Keyboard activation for canvas elements. React Flow only focuses nodes when
 * `nodesFocusable` is on, so the plate itself is focusable and mirrors what a
 * click does: this node becomes the only selected element and the canvas
 * `onSelectionChange` handler drives the inspector from there.
 */
function useKeyboardSelection() {
  const { setNodes, setEdges } = useReactFlow();
  return (id: string) => {
    setNodes((nodes) => nodes.map((node) => ({ ...node, selected: node.id === id })));
    setEdges((edges) => edges.map((edge) => ({ ...edge, selected: false })));
  };
}

export function ElementNode({ id, data, selected }: NodeProps<ElementFlowNode>) {
  const shape = shapeClass(data.type);
  const edges = useEdges();
  const updateNodeInternals = useUpdateNodeInternals();
  const pinHandles = uniquePinHandles(id, edges);
  const pinKey = pinHandles.map((pin) => formatFlowHandle(pin)).join("|");
  const isText = data.type === "text";
  const selectByKeyboard = useKeyboardSelection();

  useEffect(() => {
    updateNodeInternals(id);
  }, [id, pinKey, updateNodeInternals]);

  return (
    <>
      <NodeResizer
        isVisible={selected}
        minWidth={isText ? 80 : 120}
        minHeight={isText ? 36 : 56}
        keepAspectRatio={false}
      />
      <div
        className={`node ${isText ? "node-text" : `node-dfd ${shape} node-${data.type}`}${data.focused ? " node-focus" : ""}${selected ? " node-selected" : ""}`}
        role="button"
        tabIndex={0}
        aria-label={`${kindLabel(data.type)} ${data.label}`}
        aria-pressed={selected}
        onKeyDown={(event) => {
          if (event.key !== "Enter" && event.key !== " ") return;
          event.preventDefault();
          selectByKeyboard(id);
        }}
      >
        {!isText && data.type === "api_endpoint" && <span className="node-bar" aria-hidden="true" />}
        {!isText && <div className="kind">{kindLabel(data.type)}</div>}
        <strong title={data.label}>{data.label}</strong>
        {!isText && data.stride && data.stride.length > 0 && (
          <span className="stride-strip" aria-label="STRIDE coverage">
            {data.stride.map((bucket) => (
              <span key={bucket.id} data-hit={bucket.count > 0 ? "true" : "false"} title={bucket.label}>
                {bucket.letter}
              </span>
            ))}
          </span>
        )}
      </div>
      {!isText && data.overlay && (
        <span className={`node-mark chip chip-${data.overlay.severity}`} title="Open candidates and accepted threats">
          {data.overlay.count}
        </span>
      )}
      {!isText && data.issue && (
        <span className={`node-issue chip chip-${data.issue.level}`} title="Validation issues">
          {data.issue.count}
        </span>
      )}
      {!isText &&
        SIDE_HANDLES.map((side) => (
          <Handle
            key={side.id}
            id={`rail-${side.id}`}
            type="source"
            position={side.position}
            className="node-handle node-handle-magnet"
          />
        ))}
      {!isText &&
        pinHandles.map((pin) => {
          const handleId = formatFlowHandle(pin);
          return (
            <Handle
              key={handleId}
              id={handleId}
              type="source"
              position={SIDE_POSITION[pin.side]}
              className="node-handle node-handle-pin"
              style={pinStyle(pin.side, pin.offset)}
              isConnectable={false}
            />
          );
        })}
    </>
  );
}

function uniquePinHandles(nodeId: string, edges: Array<{ source: string; target: string; sourceHandle?: string | null; targetHandle?: string | null }>): ParsedFlowHandle[] {
  const seen = new Set<string>();
  const pins: ParsedFlowHandle[] = [];
  for (const edge of edges) {
    const ids = [
      edge.source === nodeId ? edge.sourceHandle : null,
      edge.target === nodeId ? edge.targetHandle : null,
    ];
    for (const raw of ids) {
      const parsed = parseFlowHandle(raw);
      if (!parsed) continue;
      const id = formatFlowHandle(parsed);
      if (seen.has(id)) continue;
      seen.add(id);
      pins.push(parsed);
    }
  }
  return pins;
}

function shapeClass(type: string): string {
  switch (type) {
    case "external_entity":
      return "node-entity";
    case "process":
      return "node-process";
    case "application":
    case "microservice":
      return "node-app";
    case "api_endpoint":
      return "node-api";
    case "data_store":
      return "node-store";
    case "queue":
      return "node-queue";
    case "text":
      return "node-text";
    default:
      return "node-app";
  }
}

/** Tiny DFD glyph for palette stamp buttons. */
export function StampGlyph({ type }: { type: string }) {
  return <span className={`stamp-glyph stamp-${shapeClass(type).replace("node-", "")}`} aria-hidden="true" />;
}

export function ZoneGlyph({ shape = "box" }: { shape?: "box" | "line" }) {
  return (
    <span
      className={`stamp-glyph ${shape === "line" ? "stamp-line" : "stamp-zone"}`}
      aria-hidden="true"
    />
  );
}

function BoxBoundaryNode({ id, data, selected }: NodeProps<BoundaryFlowNode>) {
  const selectByKeyboard = useKeyboardSelection();
  return (
    <>
      <NodeResizer isVisible={selected} minWidth={240} minHeight={160} />
      <div className={`boundary-fill${selected ? " boundary-selected" : ""}`} aria-hidden="true" />
      <div className="boundary-frame" aria-hidden="true">
        <span className="boundary-ring boundary-ring-t" />
        <span className="boundary-ring boundary-ring-r" />
        <span className="boundary-ring boundary-ring-b" />
        <span className="boundary-ring boundary-ring-l" />
      </div>
      <div
        className={`boundary-node${selected ? " boundary-node-selected" : ""}`}
        role="button"
        tabIndex={0}
        aria-label={`trust boundary ${data.label}`}
        aria-pressed={selected}
        onKeyDown={(event) => {
          if (event.key !== "Enter" && event.key !== " ") return;
          event.preventDefault();
          selectByKeyboard(id);
        }}
      >
        {data.label}
      </div>
    </>
  );
}

function LineBoundaryNode({ id, data, selected, width, height }: NodeProps<BoundaryFlowNode>) {
  const { locked, persistView } = useCanvasSheet();
  const { setNodes, getNodes, screenToFlowPosition } = useReactFlow();
  const selectByKeyboard = useKeyboardSelection();
  const dragCleanup = useRef<(() => void) | null>(null);
  const points = normalizeLinePoints(data.points);
  const box = { width: width && width > 0 ? width : 520, height: height && height > 0 ? height : 120 };
  const path = lineBoundaryPath(points, box);
  const nameAt = polylineLabelPoint(points);
  const showName = Boolean(data.show_label && data.label);
  const showHandles = Boolean(selected) && !locked;

  useEffect(
    () => () => {
      dragCleanup.current?.();
    },
    [],
  );

  const nodeRect = () => {
    const node = getNodes().find((item) => item.id === id);
    return node
      ? graphNodeRect(node)
      : { id, x: 0, y: 0, width: 520, height: 120 };
  };

  const applyPoints = (next: FlowWaypoint[], commit: boolean) => {
    const stored = normalizeLinePoints(next);
    const nextNodes = getNodes().map((node) =>
      node.id === id ? { ...node, data: { ...node.data, shape: "line", points: stored } } : node,
    );
    setNodes(nextNodes);
    if (commit) persistView({ nodes: nextNodes });
  };

  const onPathDoubleClick = (event: ReactMouseEvent) => {
    if (locked) return;
    event.stopPropagation();
    event.preventDefault();
    const rect = nodeRect();
    const p = screenToFlowPosition({ x: event.clientX, y: event.clientY });
    const nextSheet = insertWaypoint(linePointsToSheet(rect, points), snapPoint(p.x, p.y));
    applyPoints(
      nextSheet.map((point) => sheetPointToLine(rect, point)),
      true,
    );
  };

  const onHandlePointerDown = (
    event: ReactPointerEvent,
    index: number | "ghost",
    insertAt?: number,
  ) => {
    if (locked) return;
    event.stopPropagation();
    event.preventDefault();
    const start = [...points];
    const rect = nodeRect();

    const onMove = (move: PointerEvent) => {
      const p = screenToFlowPosition({ x: move.clientX, y: move.clientY });
      const unit = sheetPointToLine(rect, p);
      if (index === "ghost") {
        if (typeof insertAt !== "number") return;
        const next = [...start];
        next.splice(insertAt + 1, 0, unit);
        applyPoints(next, false);
        return;
      }
      const next = [...start];
      if (index < 0 || index >= next.length) return;
      next[index] = unit;
      applyPoints(next, false);
    };

    const onUp = (up: PointerEvent) => {
      dragCleanup.current?.();
      dragCleanup.current = null;
      const p = screenToFlowPosition({ x: up.clientX, y: up.clientY });
      const unit = sheetPointToLine(rect, snapPoint(p.x, p.y));
      if (index === "ghost") {
        if (typeof insertAt !== "number") return;
        const inserted = [...start];
        inserted.splice(insertAt + 1, 0, unit);
        applyPoints(dropLineBoundaryPoint(inserted, insertAt + 1, unit, box), true);
        return;
      }
      applyPoints(dropLineBoundaryPoint(start, index, unit, box), true);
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

  const onVertexDoubleClick = (event: ReactMouseEvent, index: number) => {
    if (locked) return;
    event.stopPropagation();
    event.preventDefault();
    applyPoints(removeLineBoundaryVertex(points, index), true);
  };

  const ghosts = showHandles
    ? points.slice(0, -1).map((from, i) => {
        const to = points[i + 1]!;
        return { key: `${id}-seg-${i}`, x: (from.x + to.x) / 2, y: (from.y + to.y) / 2, insertAt: i };
      })
    : [];

  return (
    <>
      <NodeResizer isVisible={selected} minWidth={80} minHeight={40} keepAspectRatio={false} />
      <svg
        className={`boundary-line${selected ? " boundary-line-selected" : ""}`}
        viewBox={`0 0 ${box.width} ${box.height}`}
        preserveAspectRatio="none"
        role="img"
        aria-label={showName ? `trust boundary ${data.label}` : "trust boundary"}
      >
        <path
          d={path}
          className="boundary-line-stroke"
          vectorEffect="non-scaling-stroke"
        />
        <path
          d={path}
          className="boundary-line-hit"
          vectorEffect="non-scaling-stroke"
          onDoubleClick={onPathDoubleClick}
        />
      </svg>
      {showName ? (
        <div
          className={`boundary-line-name${selected ? " boundary-line-name-selected" : ""}`}
          style={{ left: `${nameAt.x * 100}%`, top: `${nameAt.y * 100}%` }}
          role="button"
          tabIndex={0}
          title={data.label}
          aria-label={`trust boundary ${data.label}`}
          aria-pressed={selected}
          onKeyDown={(event) => {
            if (event.key !== "Enter" && event.key !== " ") return;
            event.preventDefault();
            selectByKeyboard(id);
          }}
        >
          {data.label}
        </div>
      ) : null}
      {showHandles &&
        ghosts.map((ghost) => (
          <span
            key={ghost.key}
            className="boundary-vertex boundary-vertex-ghost nodrag nopan"
            style={{ left: `${ghost.x * 100}%`, top: `${ghost.y * 100}%` }}
            title="Drag to add a bend"
            role="button"
            aria-label="Add a bend"
            onPointerDown={(event) => onHandlePointerDown(event, "ghost", ghost.insertAt)}
          />
        ))}
      {showHandles &&
        points.map((point, index) => (
          <span
            key={`${id}-pt-${index}`}
            className="boundary-vertex nodrag nopan"
            style={{ left: `${point.x * 100}%`, top: `${point.y * 100}%` }}
            title={
              index === 0 || index === points.length - 1
                ? "Drag to stretch"
                : "Drag onto an endpoint or double-click to remove"
            }
            role="button"
            aria-label={
              index === 0 || index === points.length - 1 ? "Stretch trust boundary" : "Remove or bend trust boundary"
            }
            onPointerDown={(event) => onHandlePointerDown(event, index)}
            onDoubleClick={(event) => onVertexDoubleClick(event, index)}
          />
        ))}
    </>
  );
}

export function BoundaryNode(props: NodeProps<BoundaryFlowNode>) {
  if (props.data.shape === "line") return <LineBoundaryNode {...props} />;
  return <BoxBoundaryNode {...props} />;
}

export const nodeTypes = { element: ElementNode, boundary: BoundaryNode } satisfies NodeTypes;
