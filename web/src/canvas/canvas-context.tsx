import { createContext, useContext, type ReactNode } from "react";
import type { Edge, Node } from "@xyflow/react";

export type CanvasSheetContextValue = {
  locked: boolean;
  /** Optional explicit graph snapshot — pass after setEdges so persist does not race the RF queue. */
  persistView: (snapshot?: { nodes?: Node[]; edges?: Edge[] }) => void;
  /** Suppress pane box-select / node drag while an endpoint is following the pointer. */
  setEndpointDragging: (active: boolean) => void;
};

/** Sheet point where the in-progress data-flow drag started (stamp-edge attachment). */
export const connectStartRef: { current: { nodeId: string; x: number; y: number } | null } = {
  current: null,
};

/** Latest pointer in flow space while a connection is in progress. */
export const connectPointerLastRef: { current: { x: number; y: number } | null } = {
  current: null,
};

/** True while a selected flow endpoint is being dragged along a stamp edge. */
export const endpointDragRef: { current: boolean } = { current: false };

const CanvasSheetContext = createContext<CanvasSheetContextValue>({
  locked: false,
  persistView: () => {},
  setEndpointDragging: () => {},
});

export function CanvasSheetProvider({
  value,
  children,
}: {
  value: CanvasSheetContextValue;
  children: ReactNode;
}) {
  return <CanvasSheetContext.Provider value={value}>{children}</CanvasSheetContext.Provider>;
}

export function useCanvasSheet(): CanvasSheetContextValue {
  return useContext(CanvasSheetContext);
}
