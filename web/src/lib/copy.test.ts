import { describe, expect, it, vi } from "vitest";
import { downloadBlob, downloadText, evidenceText, nextTransition, prettyStatus, reviewNeedsReason, reviewReasonValid, riskOverrideValid, riskBreakdownTotal, breakdownSummary, riskScoreText, riskLevelFor, assetElementIds, candidateSeverityValid, riskStatusValid, publishBlocked } from "./copy";

describe("downloadText", () => {
  it("creates an object URL and triggers a download click", () => {
    const click = vi.fn();
    const revoke = vi.fn();
    const create = vi.fn(() => "blob:test");
    vi.stubGlobal("URL", { createObjectURL: create, revokeObjectURL: revoke });
    const originalCreate = document.createElement.bind(document);
    vi.spyOn(document, "createElement").mockImplementation((tag: string) => {
      const el = originalCreate(tag);
      if (tag === "a") {
        Object.defineProperty(el, "click", { value: click });
      }
      return el;
    });
    downloadText("model.yaml", "schema_version: \"1.0\"\n", "application/yaml");
    expect(create).toHaveBeenCalled();
    expect(click).toHaveBeenCalled();
    expect(revoke).toHaveBeenCalledWith("blob:test");
    vi.restoreAllMocks();
  });

  it("downloads a blob with the given filename", () => {
    const click = vi.fn();
    const revoke = vi.fn();
    const create = vi.fn(() => "blob:diagram");
    vi.stubGlobal("URL", { createObjectURL: create, revokeObjectURL: revoke });
    const originalCreate = document.createElement.bind(document);
    vi.spyOn(document, "createElement").mockImplementation((tag: string) => {
      const el = originalCreate(tag);
      if (tag === "a") {
        Object.defineProperty(el, "click", { value: click });
      }
      return el;
    });
    const blob = new Blob(["<svg/>"], { type: "image/svg+xml" });
    downloadBlob("checkout-api.svg", blob);
    expect(create).toHaveBeenCalledWith(blob);
    expect(click).toHaveBeenCalled();
    expect(revoke).toHaveBeenCalledWith("blob:diagram");
    vi.restoreAllMocks();
  });
});

describe("workspace copy helpers", () => {
  it("pretty-prints status tokens", () => {
    expect(prettyStatus("in_review")).toBe("in review");
  });

  it("reads linked architecture element ids from asset properties", () => {
    expect(assetElementIds({ properties_json: "{\"element_ids\":[\"api\",\"db\"]}" })).toEqual([
      "api",
      "db",
    ]);
    expect(assetElementIds({ properties_json: "{}" })).toEqual([]);
  });

  it("reads evidence text when JSON is well formed", () => {
    expect(evidenceText('{"text":"Unencrypted flow across a trust boundary"}')).toBe(
      "Unencrypted flow across a trust boundary",
    );
  });

  it("returns the raw string when evidence is not JSON", () => {
    expect(evidenceText("not-json")).toBe("not-json");
  });

  it("advances the model lifecycle in order", () => {
    expect(nextTransition("draft")).toEqual({ next: "in_review", label: "Send to review" });
    expect(nextTransition("published")?.next).toBe("archived");
    expect(nextTransition("unknown")).toBeNull();
  });

  it("blocks publish only when validation errors are known", () => {
    expect(publishBlocked("in_review", [{ level: "error", code: "DANGLING_FLOW" }])).toBeNull();
    expect(publishBlocked("published", undefined)).toBeNull();
    expect(publishBlocked("published", [{ level: "warning", code: "SELF_FLOW" }])).toBeNull();
    expect(publishBlocked("published", [{ level: "error", code: "UNKNOWN_DATA" }])).toBe(
      "Validation errors block publish: UNKNOWN_DATA",
    );
  });

  it("requires a human reason for reject and suppress only", () => {
    expect(reviewNeedsReason("accept")).toBe(false);
    expect(reviewNeedsReason("reject")).toBe(true);
    expect(reviewNeedsReason("suppress")).toBe(true);
    expect(reviewReasonValid("reject", "")).toBe(false);
    expect(reviewReasonValid("reject", "  ")).toBe(false);
    expect(reviewReasonValid("suppress", "tracked in Jira SEC-12")).toBe(true);
    expect(reviewReasonValid("accept", "")).toBe(true);
  });

  it("accepts only catalog severities for candidate edits", () => {
    expect(candidateSeverityValid("critical")).toBe(true);
    expect(candidateSeverityValid("medium")).toBe(true);
    expect(candidateSeverityValid("apocalyptic")).toBe(false);
    expect(candidateSeverityValid("")).toBe(false);
  });

  it("requires a complete breakdown for the row's own method, with an explicit reason", () => {
    const dread = {
      method: "dread" as const,
      factors: [
        { factor: "damage", value: 8 },
        { factor: "reproducibility", value: 6 },
        { factor: "exploitability", value: 7 },
        { factor: "affected_users", value: 5 },
        { factor: "discoverability", value: 4 },
      ],
    };
    expect(riskOverrideValid(dread, "WAF compensating control")).toBe(true);
    // Every factor stays in 1..10: the engine rejects an out-of-range value rather than clamping
    // it, so the form does not let one be submitted.
    expect(
      riskOverrideValid(
        { ...dread, factors: dread.factors.map((row) => (row.factor === "damage" ? { factor: "damage", value: 2.5 } : row)) },
        "WAF compensating control",
      ),
    ).toBe(false);
    expect(
      riskOverrideValid(
        { ...dread, factors: dread.factors.map((row) => (row.factor === "damage" ? { factor: "damage", value: 11 } : row)) },
        "WAF compensating control",
      ),
    ).toBe(false);
    expect(riskOverrideValid({ method: "dread", factors: dread.factors.slice(0, 4) }, "WAF")).toBe(false);
    expect(riskOverrideValid(dread, "  ")).toBe(false);

    // The other two methods are validated against their own shape, not against DREAD factors.
    expect(riskOverrideValid({ method: "matrix", likelihood: 4, impact: 3 }, "reason")).toBe(true);
    expect(
      riskOverrideValid({ method: "matrix", likelihood: 4.5, impact: 3 }, "reason"),
    ).toBe(false);
    const cvss = {
      method: "cvss_31" as const,
      attack_vector: "network",
      attack_complexity: "low",
      privileges_required: "none",
      user_interaction: "none",
      scope: "unchanged",
      confidentiality: "high",
      integrity: "high",
      availability: "high",
    };
    expect(riskOverrideValid(cvss, "reason")).toBe(true);
    expect(riskOverrideValid({ ...cvss, scope: "" }, "reason")).toBe(false);
  });

  it("totals a DREAD breakdown and reads the band from the active ladder", () => {
    const dread = {
      method: "dread" as const,
      factors: [
        { factor: "damage", value: 8 },
        { factor: "reproducibility", value: 6 },
        { factor: "exploitability", value: 7 },
        { factor: "affected_users", value: 5 },
        { factor: "discoverability", value: 4 },
      ],
    };
    expect(riskBreakdownTotal(dread)).toBe(30);
    expect(riskLevelFor(30, [])).toBe("high");
    expect(riskLevelFor(31, [])).toBe("critical");
    expect(riskLevelFor(14, [])).toBe("low");
    expect(
      riskLevelFor(6, [
        { max: 5, level: "low" },
        { max: 12, level: "critical" },
      ]),
    ).toBe("critical");
  });

  it("renders each method's breakdown as a reader expects it", () => {
    expect(
      breakdownSummary({
        method: "dread",
        factors: [
          { factor: "damage", value: 8 },
          { factor: "reproducibility", value: 6 },
          { factor: "exploitability", value: 7 },
          { factor: "affected_users", value: 5 },
          { factor: "discoverability", value: 4 },
        ],
      }),
    ).toBe("D8 R6 E7 A5 D4");
    expect(breakdownSummary({ method: "matrix", likelihood: 4, impact: 3 })).toBe("L4 x I3");
    expect(
      breakdownSummary({
        method: "cvss_31",
        attack_vector: "network",
        attack_complexity: "low",
        privileges_required: "none",
        user_interaction: "none",
        scope: "unchanged",
        confidentiality: "high",
        integrity: "high",
        availability: "high",
      }),
    ).toBe("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
    expect(breakdownSummary(undefined)).toBe("—");
  });

  it("shows a CVSS base score in tenths and the other methods as integers", () => {
    expect(riskScoreText("cvss_31", 98)).toBe("9.8");
    expect(riskScoreText("cvss_31", 0)).toBe("0.0");
    expect(riskScoreText("dread", 30)).toBe("30");
    expect(riskScoreText("matrix", 16)).toBe("16");
  });

  it("accepts documented risk lifecycle statuses", () => {
    expect(riskStatusValid("treatment_planned")).toBe(true);
    expect(riskStatusValid("false_positive")).toBe(true);
    expect(riskStatusValid("wishful")).toBe(false);
  });
});
