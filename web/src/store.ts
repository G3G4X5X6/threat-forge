import { create } from "zustand";
import type { Issue } from "./api";

export type WorkspaceTab =
  | "canvas"
  | "candidates"
  | "threats"
  | "scenarios"
  | "risks"
  | "controls"
  | "requirements"
  | "findings"
  | "remediation"
  | "runs"
  | "revisions"
  | "assets"
  | "evidence"
  | "libraries"
  | "reports"
  | "activity"
  | "audit"
  | "attack"
  | "agent";

export type PaletteCommand = { id: string; label: string; hint?: string; run: () => void };

type ToastLevel = "info" | "ok" | "warn" | "error";

type Toast = { id: string; message: string; level: ToastLevel };

type EvidenceRelate = { type: string; id: string };

/** A threat carried from its detail view into the risk or scenario form. */
export type ThreatHandoff = { target: "risk" | "scenario"; threatId: string; threatTitle: string };

type UiState = {
  tab: WorkspaceTab;
  commandOpen: boolean;
  selectedId: string | null;
  evidenceRelate: EvidenceRelate | null;
  focusIds: string[];
  /** Ids selected on the architecture canvas, kept while other tabs are open. */
  canvasSelectionIds: string[];
  threatHandoff: ThreatHandoff | null;
  issues: Issue[];
  toasts: Toast[];
  extraCommands: PaletteCommand[];
  sheetCommands: PaletteCommand[];
  setTab: (tab: WorkspaceTab) => void;
  setCommandOpen: (open: boolean) => void;
  setSelectedId: (id: string | null) => void;
  setEvidenceRelate: (relate: EvidenceRelate | null) => void;
  setFocusIds: (ids: string[]) => void;
  setCanvasSelectionIds: (ids: string[]) => void;
  setThreatHandoff: (handoff: ThreatHandoff | null) => void;
  setIssues: (issues: Issue[]) => void;
  setExtraCommands: (commands: PaletteCommand[]) => void;
  setSheetCommands: (commands: PaletteCommand[]) => void;
  toast: (message: string, level?: ToastLevel) => void;
  dismiss: (id: string) => void;
};

export const useUi = create<UiState>((set) => ({
  tab: "canvas",
  commandOpen: false,
  selectedId: null,
  evidenceRelate: null,
  focusIds: [],
  canvasSelectionIds: [],
  threatHandoff: null,
  issues: [],
  toasts: [],
  extraCommands: [],
  sheetCommands: [],
  setTab: (tab) => set({ tab }),
  setCommandOpen: (commandOpen) => set({ commandOpen }),
  setSelectedId: (selectedId) => set({ selectedId }),
  setEvidenceRelate: (evidenceRelate) => set({ evidenceRelate }),
  setFocusIds: (focusIds) => set({ focusIds }),
  setCanvasSelectionIds: (canvasSelectionIds) => set({ canvasSelectionIds }),
  setThreatHandoff: (threatHandoff) => set({ threatHandoff }),
  setIssues: (issues) => set({ issues }),
  setExtraCommands: (extraCommands) => set({ extraCommands }),
  setSheetCommands: (sheetCommands) => set({ sheetCommands }),
  toast: (message, level = "info") => {
    const id = crypto.randomUUID();
    set((s) => ({ toasts: [...s.toasts, { id, message, level }] }));
    window.setTimeout(
      () => {
        set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) }));
      },
      level === "error" ? 6000 : 3200,
    );
  },
  dismiss: (id) => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),
}));
