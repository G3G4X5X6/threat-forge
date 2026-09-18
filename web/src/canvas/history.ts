import type { Architecture } from "../api";

export type HistoryStacks = {
  undo: Architecture[];
  redo: Architecture[];
};

const HISTORY_CAP = 50;

export function createHistory(): HistoryStacks {
  return { undo: [], redo: [] };
}

export function canUndo(stacks: HistoryStacks): boolean {
  return stacks.undo.length > 0;
}

export function canRedo(stacks: HistoryStacks): boolean {
  return stacks.redo.length > 0;
}

export function clearHistory(): HistoryStacks {
  return createHistory();
}

export function pushHistory(stacks: HistoryStacks, frame: Architecture): HistoryStacks {
  const copy = cloneArch(frame);
  const last = stacks.undo[stacks.undo.length - 1];
  if (last && stable(last) === stable(copy)) return stacks;
  const undo = [...stacks.undo, copy];
  if (undo.length > HISTORY_CAP) undo.shift();
  return { undo, redo: [] };
}

export function undoHistory(
  stacks: HistoryStacks,
  current: Architecture,
): { stacks: HistoryStacks; applied?: Architecture } {
  if (stacks.undo.length === 0) return { stacks };
  const undo = stacks.undo.slice(0, -1);
  const applied = stacks.undo[stacks.undo.length - 1]!;
  return {
    stacks: { undo, redo: [...stacks.redo, cloneArch(current)] },
    applied: cloneArch(applied),
  };
}

export function redoHistory(
  stacks: HistoryStacks,
  current: Architecture,
): { stacks: HistoryStacks; applied?: Architecture } {
  if (stacks.redo.length === 0) return { stacks };
  const applied = stacks.redo[stacks.redo.length - 1]!;
  const redo = stacks.redo.slice(0, -1);
  return {
    stacks: { undo: [...stacks.undo, cloneArch(current)], redo },
    applied: cloneArch(applied),
  };
}

export function architecturesEqual(a: Architecture, b: Architecture): boolean {
  return stable(a) === stable(b);
}

function cloneArch(frame: Architecture): Architecture {
  return JSON.parse(JSON.stringify(frame)) as Architecture;
}

function stable(frame: Architecture): string {
  return JSON.stringify(frame);
}
