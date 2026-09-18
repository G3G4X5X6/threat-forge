import { describe, expect, it } from "vitest";
import type { Architecture } from "../api";
import { canRedo, canUndo, clearHistory, createHistory, pushHistory, redoHistory, undoHistory } from "./history";

function arch(name: string): Architecture {
  return {
    elements: [
      {
        id: name,
        type: "process",
        name,
        position_x: 0,
        position_y: 0,
        width: 180,
        height: 72,
        tags_json: "[]",
        properties_json: "{}",
      },
    ],
    flows: [],
    boundaries: [],
    memberships: [],
  };
}

describe("canvas architecture history", () => {
  it("pushes a frame so undo restores it and enables redo", () => {
    let stacks = createHistory();
    stacks = pushHistory(stacks, arch("a"));
    expect(canUndo(stacks)).toBe(true);
    const undone = undoHistory(stacks, arch("b"));
    expect(undone.applied).toEqual(arch("a"));
    expect(canRedo(undone.stacks)).toBe(true);
    expect(undone.applied?.elements[0]?.name).toBe("a");
  });

  it("redoes the frame that undo parked", () => {
    const stacks = pushHistory(createHistory(), arch("a"));
    const undone = undoHistory(stacks, arch("b"));
    const redone = redoHistory(undone.stacks, undone.applied!);
    expect(redone.applied).toEqual(arch("b"));
    expect(canUndo(redone.stacks)).toBe(true);
    expect(canRedo(redone.stacks)).toBe(false);
  });

  it("skips pushing a frame identical to the last undo entry", () => {
    let stacks = pushHistory(createHistory(), arch("a"));
    stacks = pushHistory(stacks, arch("a"));
    expect(stacks.undo).toHaveLength(1);
  });

  it("drops the oldest frame after 50 pushes", () => {
    let stacks = createHistory();
    for (let i = 0; i < 51; i += 1) {
      stacks = pushHistory(stacks, arch(`n${i}`));
    }
    expect(stacks.undo).toHaveLength(50);
    expect(stacks.undo[0]?.elements[0]?.name).toBe("n1");
    expect(stacks.undo[49]?.elements[0]?.name).toBe("n50");
  });

  it("clear empties both stacks", () => {
    let stacks = pushHistory(createHistory(), arch("a"));
    stacks = undoHistory(stacks, arch("b")).stacks;
    stacks = clearHistory();
    expect(canUndo(stacks)).toBe(false);
    expect(canRedo(stacks)).toBe(false);
    expect(undoHistory(stacks, arch("b")).applied).toBeUndefined();
    expect(redoHistory(stacks, arch("b")).applied).toBeUndefined();
  });
});
