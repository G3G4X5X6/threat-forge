/**
 * A model's release policy: the bar its release has to clear. It is stored on the model, so the
 * gate endpoint and the publish transition judge the same thing instead of a caller having to pass
 * the bar in a query string every time.
 */
export type GatePolicy = {
  fail_on_level: string;
  fail_on_risk_score: number | null;
  fail_on_finding_severity: string;
  require_controls_verified: boolean;
  fail_on_expired_acceptance: boolean;
};

/** The bands a policy may name, ordered low → high, matching the platform's severities. */
export const GATE_SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;

/**
 * What `fail_on_risk_score` counts, per scoring method. The three methods do not share a scale, so
 * the same number means a different thing on each: a DREAD total runs 5–50, a CVSS total is the
 * published base score in tenths (98 is 9.8), and a matrix total is the product of its axes. The
 * field used to read only "Also block at score", which left the reader to guess.
 */
export function gateScoreUnit(method: string): { label: string; hint: string } {
  switch (method) {
    case "cvss_31":
      return {
        label: "Also block at score",
        hint: "CVSS v3.1 base score in tenths: 98 is 9.8",
      };
    case "matrix":
      return {
        label: "Also block at score",
        hint: "Likelihood × Impact product, so 4 × 4 is 16",
      };
    default:
      return {
        label: "Also block at score",
        hint: "DREAD total, 5–50",
      };
  }
}

export function defaultGatePolicy(): GatePolicy {
  return {
    fail_on_level: "high",
    fail_on_risk_score: null,
    fail_on_finding_severity: "high",
    require_controls_verified: false,
    fail_on_expired_acceptance: true,
  };
}

function severity(value: unknown, fallback: string): string {
  const text = String(value ?? "").trim().toLowerCase();
  return (GATE_SEVERITIES as readonly string[]).includes(text) ? text : fallback;
}

/**
 * Reads a policy off a payload or a stored JSON string. Anything unrecognised falls back to the
 * platform default for that field, so a damaged policy cannot become a bar nobody chose.
 */
export function parseGatePolicy(raw: unknown): GatePolicy {
  const fallback = defaultGatePolicy();
  let value: unknown = raw;
  if (typeof raw === "string") {
    const text = raw.trim();
    if (!text) return fallback;
    try {
      value = JSON.parse(text);
    } catch {
      return fallback;
    }
  }
  if (!value || typeof value !== "object") return fallback;
  const rec = value as Record<string, unknown>;
  const score = rec.fail_on_risk_score;
  return {
    fail_on_level: severity(rec.fail_on_level, fallback.fail_on_level),
    fail_on_risk_score:
      typeof score === "number" && Number.isInteger(score) && score >= 0 ? score : null,
    fail_on_finding_severity: severity(
      rec.fail_on_finding_severity,
      fallback.fail_on_finding_severity,
    ),
    require_controls_verified: rec.require_controls_verified === true,
    fail_on_expired_acceptance: rec.fail_on_expired_acceptance !== false,
  };
}

/**
 * The bar in one sentence, so a reader does not have to decode five fields.
 *
 * The engine renders the same sentence for reports (`gate::policy_summary`), because the platform
 * should say the same thing in both places. The wording is duplicated across the two runtimes, so
 * changing it here means changing it there.
 */
export function gatePolicySummary(policy: GatePolicy): string {
  const parts = [`risks at ${policy.fail_on_level} or above`];
  if (policy.fail_on_risk_score !== null) {
    parts.push(`or scoring ${policy.fail_on_risk_score}+`);
  }
  parts.push(`findings at ${policy.fail_on_finding_severity} or above`);
  if (policy.require_controls_verified) parts.push("every control verified");
  if (policy.fail_on_expired_acceptance) parts.push("no expired acceptance");
  return `Blocks ${parts.join(", ")}.`;
}
