import { describe, expect, it, vi } from "vitest";
import { downloadBlob, downloadText, evidenceText, nextTransition, prettyStatus, reviewNeedsReason, reviewReasonValid, riskOverrideValid, riskBreakdownTotal, breakdownSummary, riskScoreText, parseCvssVector, gateBlockerTarget, filterRisks, riskBlocksRelease, riskMethodsPresent, sortRisks, defaultSortDirection, riskLevelFor, assetElementIds, candidateSeverityValid, riskStatusValid, publishBlocked, riskAcceptNeedsReason, riskAcceptReasonValid } from "./copy";
import { defaultGatePolicy } from "./gate-policy";


describe("risk acceptance reason", () => {
  it("requires a reason when accepting, on both treat and status paths", () => {
    expect(riskAcceptNeedsReason("accept")).toBe(true);
    expect(riskAcceptNeedsReason("accepted")).toBe(true);
    expect(riskAcceptNeedsReason("mitigate")).toBe(false);
    expect(riskAcceptNeedsReason("open")).toBe(false);
    expect(riskAcceptReasonValid("accept", "")).toBe(false);
    expect(riskAcceptReasonValid("accept", "  ")).toBe(false);
    expect(riskAcceptReasonValid("accept", "Pilot exception")).toBe(true);
    expect(riskAcceptReasonValid("accepted", "Pilot exception")).toBe(true);
    expect(riskAcceptReasonValid("mitigate", "")).toBe(true);
  });
});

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

  it("narrows a risk list to the rows that block the release and to one scoring method", () => {
    const rows = [
      { id: "a", level: "critical", scoring_method: "cvss_31", status: "open" },
      { id: "b", level: "high", scoring_method: "dread", status: "open" },
      { id: "c", level: "critical", scoring_method: "matrix", status: "accepted" },
      { id: "d", level: "low", scoring_method: "dread", status: "open" },
      { id: "e", level: "critical", scoring_method: "dread", status: "verified" },
    ];
    const ids = (filtered: Array<{ id: string }>) => filtered.map((row) => row.id);
    expect(ids(filterRisks(rows, "all", false))).toEqual(["a", "b", "c", "d", "e"]);
    expect(ids(filterRisks(rows, "all", true))).toEqual(["a", "b"]);
    expect(ids(filterRisks(rows, "dread", false))).toEqual(["b", "d", "e"]);
    expect(ids(filterRisks(rows, "dread", true))).toEqual(["b"]);
    expect(ids(filterRisks(rows, "cvss_31", true))).toEqual(["a"]);
    // A settled readiness is settled whatever its band: the gate does not refuse an accepted or
    // verified critical risk, and neither does the filter.
    expect(riskBlocksRelease(rows[2])).toBe(false);
    expect(riskBlocksRelease(rows[4])).toBe(false);
    expect(riskBlocksRelease({ level: "critical", status: "open" })).toBe(true);
    expect(riskBlocksRelease({ level: "medium", status: "open" })).toBe(false);
    expect(riskBlocksRelease({ status: "open" })).toBe(false);
  });

  it("counts an accepted risk whose review date has passed as blocking the release", () => {
    // The gate refuses release over an expired acceptance whatever its band, so the
    // "blocking the release" view keeps it, including when the table passes the function
    // straight to Array.filter.
    const rows = [
      { id: "expired-low", level: "low", scoring_method: "dread", status: "accepted", accept_expires_at: "2020-01-01" },
      { id: "expired-stamp", level: "medium", scoring_method: "dread", status: "accepted", accept_expires_at: "2020-06-01T00:00:00Z" },
      { id: "current", level: "critical", scoring_method: "dread", status: "accepted", accept_expires_at: "2099-01-01" },
      { id: "never", level: "critical", scoring_method: "dread", status: "accepted", accept_expires_at: null },
      { id: "reopened", level: "low", scoring_method: "dread", status: "open", accept_expires_at: "2020-01-01" },
      { id: "open-high", level: "high", scoring_method: "dread", status: "open" },
    ];
    expect(rows.filter(riskBlocksRelease).map((row) => row.id)).toEqual([
      "expired-low",
      "expired-stamp",
      "open-high",
    ]);
    expect(
      filterRisks(rows, "all", true).map((row) => row.id),
    ).toEqual(["expired-low", "expired-stamp", "open-high"]);
    expect(riskBlocksRelease(rows[4])).toBe(false);
  });

  it("judges the blocking view by the model's own release policy", () => {
    // A model can store its own bar, and the gate endpoint judges by it. The "blocking the
    // release" view has to list the same risks, not the ones the platform defaults would refuse.
    const rows = [
      { id: "open-medium", level: "medium", scoring_method: "dread", status: "open", final_score: 24 },
      { id: "open-high", level: "high", scoring_method: "dread", status: "open", final_score: 32 },
      { id: "open-low", level: "low", scoring_method: "dread", status: "open", final_score: 12 },
      { id: "expired-low", level: "low", scoring_method: "dread", status: "accepted", final_score: 10, accept_expires_at: "2020-01-01" },
      { id: "mitigated-critical", level: "critical", scoring_method: "dread", status: "mitigated", final_score: 45 },
    ];
    const ids = (policy?: Parameters<typeof riskBlocksRelease>[1]) =>
      rows.filter((row) => riskBlocksRelease(row, policy)).map((row) => row.id);
    const base = defaultGatePolicy();
    expect(ids()).toEqual(["open-high", "expired-low"]);
    expect(ids(base)).toEqual(["open-high", "expired-low"]);
    // A stricter band pulls the open medium risk in.
    expect(ids({ ...base, fail_on_level: "medium" })).toEqual([
      "open-medium",
      "open-high",
      "expired-low",
    ]);
    // A looser band leaves only the expired acceptance.
    expect(ids({ ...base, fail_on_level: "critical" })).toEqual(["expired-low"]);
    // `info` sits below every risk band, so every open risk blocks.
    expect(ids({ ...base, fail_on_level: "info" })).toEqual([
      "open-medium",
      "open-high",
      "open-low",
      "expired-low",
    ]);
    // A numeric floor blocks an open risk below the band.
    expect(ids({ ...base, fail_on_level: "critical", fail_on_risk_score: 12 })).toEqual([
      "open-medium",
      "open-high",
      "open-low",
      "expired-low",
    ]);
    // A policy that does not fail on expired acceptances treats the acceptance as settled.
    expect(ids({ ...base, fail_on_expired_acceptance: false })).toEqual(["open-high"]);
    expect(
      filterRisks(rows, "all", true, { ...base, fail_on_level: "medium" }).map((row) => row.id),
    ).toEqual(["open-medium", "open-high", "expired-low"]);
  });

  it("lists the scoring methods a risk list actually contains", () => {
    expect(
      riskMethodsPresent([
        { scoring_method: "matrix" },
        { scoring_method: "dread" },
        { scoring_method: "matrix" },
        { scoring_method: "cvss_31" },
        {},
      ]),
    ).toEqual(["cvss_31", "dread", "matrix"]);
    expect(riskMethodsPresent([])).toEqual([]);
  });

  it("orders a risk list, worst-first by default and stably", () => {
    const rows = [
      { id: "a", title: "beta", level: "medium", status: "open", final_score: 20, updated_at: "2026-01-02" },
      { id: "b", title: "Alpha", level: "critical", status: "open", final_score: 45, updated_at: "2025-12-31" },
      { id: "c", title: "gamma", level: "high", status: "accepted", final_score: 30, updated_at: "2026-01-03" },
      { id: "d", title: "delta", level: "high", status: "open", final_score: 30, updated_at: "2026-01-01" },
    ];
    const ids = (sorted: Array<{ id: string }>) => sorted.map((row) => row.id);

    // Severity keys default to worst-first; a title defaults to A-Z.
    expect(defaultSortDirection("score")).toBe("desc");
    expect(defaultSortDirection("level")).toBe("desc");
    expect(defaultSortDirection("updated")).toBe("desc");
    expect(defaultSortDirection("title")).toBe("asc");

    expect(ids(sortRisks(rows, "level", "desc"))).toEqual(["b", "c", "d", "a"]);
    expect(ids(sortRisks(rows, "level", "asc"))).toEqual(["a", "c", "d", "b"]);
    expect(ids(sortRisks(rows, "score", "desc"))).toEqual(["b", "c", "d", "a"]);
    expect(ids(sortRisks(rows, "score", "asc"))).toEqual(["a", "c", "d", "b"]);
    expect(ids(sortRisks(rows, "title", "asc"))).toEqual(["b", "a", "d", "c"]);
    expect(ids(sortRisks(rows, "updated", "desc"))).toEqual(["c", "a", "d", "b"]);
    expect(ids(sortRisks(rows, "updated", "asc"))).toEqual(["b", "d", "a", "c"]);
    expect(ids(sortRisks(rows, "status", "asc"))).toEqual(["c", "a", "b", "d"]);

    // Two rows that tie keep the order they arrived in, so a list does not shuffle between
    // renders, and the input array is left alone.
    expect(ids(sortRisks(rows, "level", "desc")).slice(1, 3)).toEqual(["c", "d"]);
    expect(ids(rows)).toEqual(["a", "b", "c", "d"]);
    // A row with no band sorts below every real one rather than above them all.
    expect(ids(sortRisks([{ id: "x" }, ...rows], "level", "desc"))).toEqual([
      "b",
      "c",
      "d",
      "a",
      "x",
    ]);
  });

  it("reads a pasted CVSS vector into the eight metric values", () => {
    const parsed = parseCvssVector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
    expect(parsed).toEqual({
      ok: true,
      values: {
        attack_vector: "network",
        attack_complexity: "low",
        privileges_required: "none",
        user_interaction: "none",
        scope: "unchanged",
        confidentiality: "high",
        integrity: "high",
        availability: "high",
      },
    });
    // A hand-written vector may be lower case, reordered, or carry a trailing slash. The metric
    // letters are distinct from each other, so the order says nothing about the meaning.
    const loose = parseCvssVector("cvss:3.1/i:l/av:a/pr:h/ui:r/s:c/c:l/ac:h/A:L/");
    expect(loose.ok).toBe(true);
    if (loose.ok) {
      expect(loose.values.attack_vector).toBe("adjacent");
      expect(loose.values.attack_complexity).toBe("high");
      expect(loose.values.privileges_required).toBe("high");
      expect(loose.values.user_interaction).toBe("required");
      expect(loose.values.scope).toBe("changed");
      expect(loose.values.confidentiality).toBe("low");
      expect(loose.values.integrity).toBe("low");
      expect(loose.values.availability).toBe("low");
    }
    // A vector naming one metric twice is refused, not read as a duplicate.
    expect(
      parseCvssVector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/A:L"),
    ).toEqual({ ok: false, error: "A appears more than once" });
  });

  it("maps a release blocker onto the tab that holds its record", () => {
    expect(gateBlockerTarget("open_high_risk")).toEqual({
      tab: "risks",
      label: "Risks",
      opensRecord: true,
    });
    expect(gateBlockerTarget("expired_acceptance")?.tab).toBe("risks");
    expect(gateBlockerTarget("open_high_finding")?.tab).toBe("findings");
    expect(gateBlockerTarget("unverified_control")?.tab).toBe("controls");
    // An unknown code is reported without a link rather than dropped or mis-routed.
    expect(gateBlockerTarget("something_new")).toBeNull();
    expect(gateBlockerTarget(undefined)).toBeNull();
  });

  it("says what is wrong with a vector it cannot read rather than guessing", () => {
    const error = (vector: string) => {
      const parsed = parseCvssVector(vector);
      return parsed.ok ? "" : parsed.error;
    };
    expect(error("")).toContain("Paste a vector");
    expect(error("AV:N/AC:L")).toContain("CVSS:3.1/");
    expect(error("CVSS:2.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toContain("not supported");
    expect(error("CVSS:3.1/XX:Q/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toContain("XX");
    expect(error("CVSS:3.1/AV:satellite/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toContain("AV");
    expect(error("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")).toContain("missing A");
    expect(error("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/A:L")).toContain(
      "more than once",
    );
  });

  it("accepts documented risk lifecycle statuses", () => {
    expect(riskStatusValid("treatment_planned")).toBe(true);
    expect(riskStatusValid("false_positive")).toBe(true);
    expect(riskStatusValid("wishful")).toBe(false);
  });
});
