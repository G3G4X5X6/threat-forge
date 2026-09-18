import { describe, expect, it } from "vitest";
import type { EntityDiff } from "../api";
import { commitBlockedMessage, describeTally, hasDiff, inventorySummary, previewLabels } from "./import-draft";

const empty: EntityDiff = { added: [], removed: [], changed: [] };

describe("import draft review copy", () => {
  it("summarizes added, removed, and changed counts", () => {
    expect(describeTally("Elements", empty)).toBe("Elements +0 / -0 / ~0");
    expect(
      describeTally("Flows", {
        added: [{ id: "a", label: "A" }],
        removed: [{ id: "b", label: "B" }],
        changed: [{ id: "c", label: "C", fields: ["protocol"] }],
      }),
    ).toBe("Flows +1 / -1 / ~1");
    expect(hasDiff(empty)).toBe(false);
    expect(hasDiff({ ...empty, added: [{ id: "a", label: "A" }] })).toBe(true);
  });

  it("previews labels and blocks commit when errors remain", () => {
    expect(previewLabels([{ label: "API" }, { label: "DB" }, { label: "Cache" }], 2)).toBe(
      "API, DB +1 more",
    );
    expect(commitBlockedMessage(true, [{ level: "error", code: "X", message: "no" }])).toBeNull();
    expect(commitBlockedMessage(false, [{ level: "error", code: "X", message: "no" }])).toBe(
      "Commit is blocked until 1 validation error is fixed.",
    );
    expect(inventorySummary({ elements: 3, flows: 2, boundaries: 1 })).toBe(
      "3 elements, 2 flows, 1 boundary",
    );
    expect(
      commitBlockedMessage(false, [
        { level: "error", code: "A", message: "a" },
        { level: "error", code: "B", message: "b" },
        { level: "warning", code: "C", message: "c" },
      ]),
    ).toBe("Commit is blocked until 2 validation errors are fixed.");
  });
});
