import { describe, expect, it } from "vitest";
import { sameSelection, selectionFromPicked } from "./inspector";

describe("canvas selection helpers", () => {
  it("builds a flow selection from a single picked edge without allocating a many-selection", () => {
    expect(selectionFromPicked([{ kind: "flow", id: "flow-1" }])).toEqual({ kind: "flow", id: "flow-1" });
    expect(selectionFromPicked([])).toBeNull();
    expect(selectionFromPicked([
      { kind: "element", id: "api" },
      { kind: "flow", id: "flow-1" },
    ])).toEqual({ kind: "many", ids: ["api", "flow-1"] });
  });

  it("treats equivalent selections as equal so reconnect setState does not loop", () => {
    expect(sameSelection({ kind: "flow", id: "flow-1" }, { kind: "flow", id: "flow-1" })).toBe(true);
    expect(sameSelection({ kind: "flow", id: "flow-1" }, { kind: "flow", id: "flow-2" })).toBe(false);
    expect(
      sameSelection({ kind: "many", ids: ["a", "b"] }, { kind: "many", ids: ["a", "b"] }),
    ).toBe(true);
    expect(sameSelection({ kind: "element", id: "api" }, null)).toBe(false);
  });
});
