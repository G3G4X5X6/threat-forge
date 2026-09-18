import { describe, expect, it } from "vitest";
import { cellClass, filterAttackTechniques, navigatorDownloadName } from "./attack";

describe("filterAttackTechniques", () => {
  it("drops tactics and matches technique keys", () => {
    expect(
      filterAttackTechniques(
        [
          { key: "TA0001", name: "Initial Access", item_kind: "tactic" },
          { key: "T1190", name: "Exploit Public-Facing Application", item_kind: "technique" },
        ],
        "t119",
      ),
    ).toEqual([
      { key: "T1190", name: "Exploit Public-Facing Application", item_kind: "technique" },
    ]);
  });
});

describe("cellClass", () => {
  it("stamps coverage status onto the cell", () => {
    expect(cellClass("candidate")).toBe("attack-cell attack-cell-candidate");
    expect(cellClass("threat")).toBe("attack-cell attack-cell-threat");
  });
});

describe("navigatorDownloadName", () => {
  it("slugs the model name", () => {
    expect(navigatorDownloadName("Checkout API")).toBe("checkout-api-attack-navigator.json");
  });
});
