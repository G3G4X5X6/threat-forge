import { describe, expect, it } from "vitest";
import {
  defaultGatePolicy,
  GATE_SEVERITIES,
  gatePolicySummary,
  gateScoreUnit,
  parseGatePolicy,
} from "./gate-policy";

describe("gate policy", () => {
  it("falls back to the platform defaults for anything it cannot read", () => {
    expect(parseGatePolicy(undefined)).toEqual(defaultGatePolicy());
    expect(parseGatePolicy("")).toEqual(defaultGatePolicy());
    expect(parseGatePolicy("{not json")).toEqual(defaultGatePolicy());
    expect(parseGatePolicy(42)).toEqual(defaultGatePolicy());
    expect(parseGatePolicy({ fail_on_level: "super-high" })).toEqual({
      ...defaultGatePolicy(),
      // A severity the platform does not have cannot become the bar.
      fail_on_level: "high",
    });
  });

  it("reads a stored policy, including one that equals the defaults", () => {
    const stored = parseGatePolicy(
      JSON.stringify({
        fail_on_level: "medium",
        fail_on_risk_score: 20,
        fail_on_finding_severity: "critical",
        require_controls_verified: true,
        fail_on_expired_acceptance: false,
      }),
    );
    expect(stored).toEqual({
      fail_on_level: "medium",
      fail_on_risk_score: 20,
      fail_on_finding_severity: "critical",
      require_controls_verified: true,
      fail_on_expired_acceptance: false,
    });
    // An object works as well as a JSON string.
    expect(parseGatePolicy({ fail_on_level: "low" }).fail_on_level).toBe("low");
    // An absent numeric floor is `null`, not 0, which would block every risk.
    expect(parseGatePolicy({ fail_on_level: "high" }).fail_on_risk_score).toBeNull();
    expect(parseGatePolicy({ fail_on_risk_score: -1 }).fail_on_risk_score).toBeNull();
    expect(parseGatePolicy({ fail_on_risk_score: 1.5 }).fail_on_risk_score).toBeNull();
    // Expiry blocks unless it was explicitly switched off.
    expect(parseGatePolicy({}).fail_on_expired_acceptance).toBe(true);
  });

  it("summarises the bar in one sentence", () => {
    expect(gatePolicySummary(defaultGatePolicy())).toBe(
      "Blocks risks at high or above, findings at high or above, no expired acceptance.",
    );
    expect(
      gatePolicySummary({
        fail_on_level: "medium",
        fail_on_risk_score: 12,
        fail_on_finding_severity: "critical",
        require_controls_verified: true,
        fail_on_expired_acceptance: false,
      }),
    ).toBe(
      "Blocks risks at medium or above, or scoring 12+, findings at critical or above, every control verified.",
    );
  });

  it("names the severities the platform has", () => {
    expect([...GATE_SEVERITIES]).toEqual(["info", "low", "medium", "high", "critical"]);
  });

  it("says what the numeric floor counts for the active method", () => {
    // The same number means a different thing per method, so the form states the unit rather than
    // leaving the reader to guess.
    expect(gateScoreUnit("dread").hint).toContain("DREAD total");
    expect(gateScoreUnit("dread").hint).toContain("5–50");
    expect(gateScoreUnit("cvss_31").hint).toContain("tenths");
    expect(gateScoreUnit("cvss_31").hint).toContain("9.8");
    expect(gateScoreUnit("matrix").hint).toContain("product");
    // An unknown method reads as the platform default rather than as nothing.
    expect(gateScoreUnit("whatever")).toEqual(gateScoreUnit("dread"));
    expect(gateScoreUnit("dread").label).toBe("Also block at score");
  });
});
