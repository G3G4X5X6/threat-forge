import { createContext, useContext } from "react";

export type CanvasSheetContextValue = {
  locked: boolean;
  persistView: () => void;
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
  children: React.ReactNode;
}) {
  return <CanvasSheetContext.Provider value={value}>{children}</CanvasSheetContext.Provider>;
}

export function useCanvasSheet(): CanvasSheetContextValue {
  return useContext(CanvasSheetContext);
}
