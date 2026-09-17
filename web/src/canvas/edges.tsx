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
import type { MouseEvent as ReactMouseEvent } from "react";
import type { IssueMark, OverlayMark } from "./graph";

export type FlowEdgeData = {
  authentication_json?: string;
  encryption_json?: string;
  overlay?: OverlayMark;
  issue?: IssueMark;
  crosses?: boolean;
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
  const { setEdges, setNodes } = useReactFlow();
  const [path, labelX, labelY] = getBezierPath({
    sourceX,
    sourceY,
    targetX,
    targetY,
    sourcePosition,
    targetPosition,
  });
  const crosses = Boolean(data?.crosses);
  const protocol = typeof label === "string" ? label : "";
  const selectThis = (event: ReactMouseEvent) => {
    event.stopPropagation();
    setNodes((nodes) => nodes.map((node) => ({ ...node, selected: false })));
    setEdges((edges) => edges.map((edge) => ({ ...edge, selected: edge.id === id })));
  };
  return (
    <>
      <BaseEdge id={id} path={path} markerEnd={markerEnd} style={style} interactionWidth={24} />
      {protocol && (
        <EdgeLabelRenderer>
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
        </EdgeLabelRenderer>
      )}
    </>
  );
}

export const edgeTypes = { flow: FlowEdgeView } satisfies EdgeTypes;

export function flowMarker(color: string) {
  return { type: MarkerType.ArrowClosed, width: 16, height: 16, color };
}
