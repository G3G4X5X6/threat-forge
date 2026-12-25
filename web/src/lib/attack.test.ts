import { describe, expect, it } from "vitest";
import { cellClass, cellClassWithPath, filterAttackTechniques, navigatorDownloadName, pathTechniqueSet } from "./attack";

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


describe("attack path highlighting", () => {
  it("unions technique keys and filters by selected path", () => {
    const paths = [
      { id: "a", technique_keys: ["T1190", "T1078"] },
      { id: "b", technique_keys: ["T1005"] },
    ];
    expect([...pathTechniqueSet(paths)].sort()).toEqual(["T1005", "T1078", "T1190"]);
    expect([...pathTechniqueSet(paths, "b")]).toEqual(["T1005"]);
  });

  it("marks cells on a path", () => {
    const keys = new Set(["T1190"]);
    expect(cellClassWithPath("none", "T1190", keys)).toContain("attack-cell-on-path");
    expect(cellClassWithPath("none", "T9999", keys)).not.toContain("attack-cell-on-path");
  });
});
