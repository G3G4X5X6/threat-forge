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

export function ElementNode({ data }: NodeProps<ElementFlowNode>) {
  return (
    <div className={`node ${data.type}${data.focused ? " node-focus" : ""}`} role="button" aria-label={`${data.type.replaceAll("_", " ")} ${data.label}`}>
      <Handle type="target" position={Position.Left} />
      <div className="kind">{data.type.replaceAll("_", " ")}</div>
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
      <Handle type="source" position={Position.Right} />
    </div>
  );
}

export function BoundaryNode({ data, selected }: NodeProps<BoundaryFlowNode>) {
  return (
    <>
      <NodeResizer isVisible={selected} minWidth={240} minHeight={160} />
      <div className="boundary-fill" aria-hidden="true" />
      <div className="boundary-node" role="button" aria-label={`trust boundary ${data.label}`}>
        {data.label}
      </div>
    </>
  );
}

export const nodeTypes = { element: ElementNode, boundary: BoundaryNode } satisfies NodeTypes;
