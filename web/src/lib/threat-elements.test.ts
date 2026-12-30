import { describe, expect, it } from "vitest";
import {
  defaultElementSelection,
  riskTitleForThreat,
  sameElementIds,
  threatElementIds,
  toggleElementId,
} from "./threat-elements";

const elements = [
  { id: "internet", name: "Internet user" },
  { id: "api", name: "Public API" },
  { id: "db", name: "Orders database" },
];

describe("threat element selection helpers", () => {
  it("defaults a new threat to the canvas selection, keeping only this model's elements", () => {
    expect(defaultElementSelection(["api", "flow-1", "db", "production-boundary"], elements)).toEqual(["api", "db"]);
    expect(defaultElementSelection(["other-model-element"], elements)).toEqual([]);
    expect(defaultElementSelection([], elements)).toEqual([]);
  });

  it("drops duplicates and blanks from the canvas selection", () => {
    expect(defaultElementSelection(["api", " api ", "", "api"], elements)).toEqual(["api"]);
  });

  it("toggles an element in and out of the selection without duplicating it", () => {
    const once = toggleElementId(["api"], "db");
    expect(once).toEqual(["api", "db"]);
    expect(toggleElementId(once, "api")).toEqual(["db"]);
    expect(toggleElementId(["api"], "api")).toEqual([]);
  });

  it("reads a threat's stored affected elements", () => {
    expect(threatElementIds('["api","db","api",""]')).toEqual(["api", "db"]);
    expect(threatElementIds("not json")).toEqual([]);
    expect(threatElementIds(undefined)).toEqual([]);
    expect(threatElementIds(["api", 3])).toEqual(["api"]);
  });

  it("compares element selections regardless of order", () => {
    expect(sameElementIds(["api", "db"], ["db", "api"])).toBe(true);
    expect(sameElementIds(["api"], ["api", "db"])).toBe(false);
    expect(sameElementIds([], [])).toBe(true);
  });

  it("names a risk after its threat unless a title was already typed", () => {
    expect(riskTitleForThreat("", "Replay attack")).toBe("Replay attack");
    expect(riskTitleForThreat("   ", "Replay attack")).toBe("Replay attack");
    expect(riskTitleForThreat("My own title", "Replay attack")).toBe("My own title");
  });
});
