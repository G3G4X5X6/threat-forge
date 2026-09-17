import { Handle, NodeResizer, Position, type Node, type NodeProps, type NodeTypes } from "@xyflow/react";
import type { OverlayMark, IssueMark, StrideBucket } from "./graph";

export type ElementData = {
  label: string;
  type: string;
  overlay?: OverlayMark;
  issue?: IssueMark;
  focused?: boolean;
  stride?: StrideBucket[];
};
export type BoundaryData = { label: string };
export type ElementFlowNode = Node<ElementData, "element">;
export type BoundaryFlowNode = Node<BoundaryData, "boundary">;
export type CanvasNode = ElementFlowNode | BoundaryFlowNode;

const SIDE_HANDLES: Array<{ id: string; position: Position }> = [
  { id: "top", position: Position.Top },
  { id: "right", position: Position.Right },
  { id: "bottom", position: Position.Bottom },
  { id: "left", position: Position.Left },
];

function kindLabel(type: string) {
  return type.replaceAll("_", " ");
}

export function ElementNode({ data, selected }: NodeProps<ElementFlowNode>) {
  const shape = shapeClass(data.type);
  return (
    <>
      <NodeResizer
        isVisible={selected}
        minWidth={120}
        minHeight={56}
        keepAspectRatio={false}
      />
      <div
        className={`node node-dfd ${shape}${data.focused ? " node-focus" : ""}${selected ? " node-selected" : ""}`}
        role="button"
        aria-label={`${kindLabel(data.type)} ${data.label}`}
      >
        {data.type === "api_endpoint" && <span className="node-bar" aria-hidden="true" />}
        <div className="kind">{kindLabel(data.type)}</div>
        <strong>{data.label}</strong>
        {data.stride && data.stride.length > 0 && (
          <span className="stride-strip" aria-label="STRIDE coverage">
            {data.stride.map((bucket) => (
              <span key={bucket.id} data-hit={bucket.count > 0 ? "true" : "false"} title={bucket.label}>
                {bucket.letter}
              </span>
            ))}
          </span>
        )}
      </div>
      {data.overlay && (
        <span className={`node-mark chip chip-${data.overlay.severity}`} title="Open candidates and accepted threats">
          {data.overlay.count}
        </span>
      )}
      {data.issue && (
        <span className={`node-issue chip chip-${data.issue.level}`} title="Validation issues">
          {data.issue.count}
        </span>
      )}
      {SIDE_HANDLES.map((side) => (
        <Handle key={side.id} id={side.id} type="source" position={side.position} className="node-handle" />
      ))}
    </>
  );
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
    default:
      return "node-app";
  }
}

/** Tiny DFD glyph for palette stamp buttons. */
export function StampGlyph({ type }: { type: string }) {
  return <span className={`stamp-glyph stamp-${shapeClass(type).replace("node-", "")}`} aria-hidden="true" />;
}

export function ZoneGlyph() {
  return <span className="stamp-glyph stamp-zone" aria-hidden="true" />;
}

export function BoundaryNode({ data, selected }: NodeProps<BoundaryFlowNode>) {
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
        aria-label={`trust boundary ${data.label}`}
      >
        {data.label}
      </div>
    </>
  );
}

export const nodeTypes = { element: ElementNode, boundary: BoundaryNode } satisfies NodeTypes;
