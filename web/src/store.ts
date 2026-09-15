import { create } from "zustand";

export type WorkspaceTab =
  | "canvas"
  | "candidates"
  | "threats"
  | "scenarios"
  | "risks"
  | "controls"
  | "findings"
  | "remediation"
  | "runs"
  | "revisions"
  | "libraries"
  | "reports"
  | "audit";

export type PaletteCommand = { id: string; label: string; hint?: string; run: () => void };

type Toast = { id: string; message: string };

type UiState = {
  tab: WorkspaceTab;
  commandOpen: boolean;
  selectedId: string | null;
  toasts: Toast[];
  extraCommands: PaletteCommand[];
  setTab: (tab: WorkspaceTab) => void;
  setCommandOpen: (open: boolean) => void;
  setSelectedId: (id: string | null) => void;
  setExtraCommands: (commands: PaletteCommand[]) => void;
  toast: (message: string) => void;
  dismiss: (id: string) => void;
};

export const useUi = create<UiState>((set) => ({
  tab: "canvas",
  commandOpen: false,
  selectedId: null,
  toasts: [],
  extraCommands: [],
  setTab: (tab) => set({ tab }),
  setCommandOpen: (commandOpen) => set({ commandOpen }),
  setSelectedId: (selectedId) => set({ selectedId }),
  setExtraCommands: (extraCommands) => set({ extraCommands }),
  toast: (message) => {
    const id = crypto.randomUUID();
    set((s) => ({ toasts: [...s.toasts, { id, message }] }));
    window.setTimeout(() => {
      set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) }));
    }, 3200);
  },
  dismiss: (id) => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),
}));
