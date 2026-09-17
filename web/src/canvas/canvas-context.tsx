import { createContext, useContext, type ReactNode } from "react";
import type { Edge, Node } from "@xyflow/react";

export type CanvasSheetContextValue = {
  locked: boolean;
  /** Optional explicit graph snapshot — pass after setEdges so persist does not race the RF queue. */
  persistView: (snapshot?: { nodes?: Node[]; edges?: Edge[] }) => void;
};

const CanvasSheetContext = createContext<CanvasSheetContextValue>({
  locked: false,
  persistView: () => {},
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
