import { describe, expect, it } from "vitest";
import { canvasWrapAtPoint, movementStartsPlace, STAMP_PLACE_SLOP } from "./stamp-place";

describe("stamp place gesture", () => {
  it("keeps tiny movement as a click so palette click-to-stamp still works", () => {
    expect(movementStartsPlace(0, 0)).toBe(false);
    expect(movementStartsPlace(STAMP_PLACE_SLOP, 0)).toBe(false);
    expect(movementStartsPlace(3, 4)).toBe(false);
  });

  it("starts a place-drag after the click slop so stamps are not native-HTML5-dragged", () => {
    expect(movementStartsPlace(STAMP_PLACE_SLOP + 1, 0)).toBe(true);
    expect(movementStartsPlace(0, 10)).toBe(true);
  });

  it("places only when the pointer is released over the sheet wrap", () => {
    const wrap = { closest: (sel: string) => (sel === ".canvas-wrap" ? (wrap as unknown as Element) : null) };
    const miss = { closest: () => null };
    expect(canvasWrapAtPoint(12, 20, { elementFromPoint: () => wrap })).toBe(wrap);
    expect(canvasWrapAtPoint(12, 20, { elementFromPoint: () => miss })).toBeNull();
    expect(canvasWrapAtPoint(12, 20, { elementFromPoint: () => null })).toBeNull();
  });
});
