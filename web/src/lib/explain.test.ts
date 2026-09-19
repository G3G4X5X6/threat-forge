import { describe, expect, it } from "vitest";
import { explainCandidate, originForThreat, recommendationLines } from "./explain";

describe("explainCandidate", () => {
  it("shows the recorded value and the linked restricted data", () => {
    const view = explainCandidate(
      JSON.stringify({
        stride: "information-disclosure",
        rule_version: "1.0.0",
        conditions: {
          all: [
            { expr: "element.internet_exposed == true" },
            { expr: "element.handles_restricted_data == true" },
          ],
        },
        context: {
          element: {
            internet_exposed: true,
            handles_restricted_data: true,
            data: [{ name: "Customer PII", sensitivity: "restricted" }],
            boundaries: [{ name: "Edge" }],
            traversal: {
              nodes: [{ name: "Orders DB", data: [{ name: "Customer PII", sensitivity: "restricted" }] }],
            },
          },
        },
      }),
    );
    expect(view?.stride).toBe("information-disclosure");
    expect(view?.conditions.map((row) => row.actual)).toEqual(["true", "true"]);
    expect(view?.citations).toContain("Customer PII (restricted)");
    expect(view?.citations).toContain("boundary Edge");
    expect(view?.citations).toContain("Orders DB / Customer PII (restricted)");
    expect(view?.citations).not.toContain("project");
  });

  it("cites the owning project name when Analyze recorded one", () => {
    const view = explainCandidate(
      JSON.stringify({
        context: {
          model: { project: { id: "p1", name: " Payments " } },
          element: {},
        },
      }),
    );
    expect(view?.citations).toEqual(["project Payments"]);
    const blank = explainCandidate(
      JSON.stringify({
        context: { model: { project: { id: "p1", name: "  " } } },
      }),
    );
    expect(blank?.citations).toEqual([]);
  });

  it("does not invent a value when the path was not recorded", () => {
    const view = explainCandidate(
      JSON.stringify({
        conditions: { all: [{ expr: "element.missing_flag == true" }] },
        context: { element: {} },
      }),
    );
    expect(view?.conditions[0]?.actual).toBe("missing");
    expect(view?.citations).toEqual([]);
  });
});

describe("recommendationLines", () => {
  it("keeps stored recommendation text and drops blanks", () => {
    expect(
      recommendationLines(
        JSON.stringify(["Apply control `private-data-store`", "  ", 12, { control_id: "x" }]),
      ),
    ).toEqual(["Apply control `private-data-store`"]);
  });

  it("returns nothing when the payload is not a list", () => {
    expect(recommendationLines("not-json")).toEqual([]);
    expect(recommendationLines("{}")).toEqual([]);
  });
});

describe("originForThreat", () => {
  const candidate = {
    id: "c1",
    rule_id: "stride.disclosure-restricted-data",
    explanation_json: "{\"stride\":\"information-disclosure\"}",
    recommendations_json: "[\"Keep restricted data off internet-exposed components.\"]",
  };

  it("returns the stored candidate when the threat still points at it", () => {
    expect(originForThreat({ candidate_id: "c1" }, [candidate])).toEqual({
      kind: "candidate",
      candidate,
    });
  });

  it("does not invent an explanation when the candidate is gone", () => {
    expect(originForThreat({ candidate_id: "missing" }, [candidate])).toEqual({ kind: "missing" });
  });

  it("labels a library threat without pretending a rule fired", () => {
    expect(
      originForThreat({ candidate_id: null, generated_by: "library", library_id: "spoofing-entry" }, []),
    ).toEqual({ kind: "library", libraryId: "spoofing-entry" });
  });

  it("labels a hand-recorded threat as manual rather than inventing an origin", () => {
    expect(
      originForThreat({ candidate_id: null, generated_by: "manual", library_id: null }, []),
    ).toEqual({ kind: "manual" });
    // A manual threat cannot fall through to the library branch even if a library id lingers.
    expect(
      originForThreat({ candidate_id: null, generated_by: "manual", library_id: "spoofing-entry" }, []),
    ).toEqual({ kind: "manual" });
  });
});
