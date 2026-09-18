export type CanvasHotkey =
  | "ignore"
  | "undo"
  | "redo"
  | "copy"
  | "paste"
  | "select-tool"
  | "connect-tool"
  | "pan-tool"
  | "arrange"
  | "next-stride"
  | "escape"
  | null;

export type CanvasHotkeyEvent = {
  key: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
  shiftKey?: boolean;
  target: EventTarget | null;
};

export function classifyCanvasHotkey(event: CanvasHotkeyEvent): CanvasHotkey {
  if (isEditingField(event.target)) return "ignore";
  const key = event.key;
  const mod = Boolean(event.ctrlKey || event.metaKey);
  const shift = Boolean(event.shiftKey);
  const lower = key.length === 1 ? key.toLowerCase() : key;

  if (mod && lower === "z") return shift ? "redo" : "undo";
  if (mod && lower === "y") return "redo";
  if (mod && lower === "c") return "copy";
  if (mod && lower === "v") return "paste";
  if (key === "Escape") return "escape";
  if (shift && lower === "w") return "next-stride";
  if (shift && lower === "a") return "arrange";
  if (mod) return null;
  if (lower === "v") return "select-tool";
  if (lower === "c") return "connect-tool";
  if (lower === "h") return "pan-tool";
  return null;
}

function isEditingField(target: EventTarget | null): boolean {
  if (!(target instanceof Element)) return false;
  return Boolean(target.closest("input, textarea, select, [contenteditable], [contenteditable='true']"));
}
