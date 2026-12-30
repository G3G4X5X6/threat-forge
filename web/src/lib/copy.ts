import { CVSS31_METRICS, DREAD_FACTORS } from "../api";
import type { RiskBreakdown } from "../api";
import { expiredAcceptanceDate } from "./acceptance-expiry";
import { defaultGatePolicy, GATE_SEVERITIES, type GatePolicy } from "./gate-policy";

export function downloadBlob(filename: string, blob: Blob) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

export function downloadText(filename: string, content: string, mime = "text/plain") {
  downloadBlob(filename, new Blob([content], { type: mime }));
}

export const EXAMPLE_MODEL = `schema_version: "1.0"
id: "tm-example"
name: "Example REST API"
environment: "production"
elements:
  - id: internet
    type: external_entity
    name: Internet User
    position: { x: 48, y: 140 }
  - id: api
    type: process
    subtype: service
    name: API Service
    position: { x: 280, y: 140 }
    properties:
      internet_exposed: true
      authentication:
        required: false
  - id: db
    type: data_store
    name: PostgreSQL Database
    position: { x: 520, y: 140 }
flows:
  - id: flow-1
    source_id: internet
    target_id: api
    protocol: HTTPS
    authentication: { required: false }
    encryption: { enabled: true }
  - id: flow-2
    source_id: api
    target_id: db
    protocol: PostgreSQL
    encryption: { enabled: true }
boundaries:
  - id: production-boundary
    name: Production
    position: { x: 220, y: 48 }
    size: { width: 520, height: 280 }
    member_ids: [api, db]
`;

export function evidenceText(raw: string) {
  try {
    const v = JSON.parse(raw) as { text?: string };
    return v.text ?? raw;
  } catch {
    return raw;
  }
}

/** One date vocabulary for every table, so the same value never renders two ways. */
export function formatDate(value: unknown): string {
  const raw = String(value ?? "").trim();
  if (!raw) return "—";
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw.slice(0, 10);
  return d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

/** Date plus a short local time, for audit-style rows. */
export function formatDateTime(value: unknown): string {
  const raw = String(value ?? "").trim();
  if (!raw) return "—";
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw.slice(0, 19);
  return `${d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" })} ${d.toLocaleTimeString(
    undefined,
    { hour: "2-digit", minute: "2-digit" },
  )}`;
}

/**
 * Maps a status/severity string onto one of the shared chip variants, so the
 * same state reads the same colour everywhere instead of rendering plain.
 */
export function statusChipClass(value: unknown): string {
  const key = String(value ?? "").trim().toLowerCase();
  if (!key) return "chip";
  if (["critical", "high", "error", "fail", "rejected", "blocked", "overdue"].includes(key)) {
    return "chip chip-danger";
  }
  if (["medium", "warning", "warn", "partial", "in_review", "in_progress", "pending", "deferred", "accepted_risk"].includes(key)) {
    return "chip chip-warning";
  }
  if (["low", "info", "open", "planned", "draft"].includes(key)) return "chip chip-info";
  if (["resolved", "closed", "verified", "mitigated", "pass", "done", "complete", "completed", "accepted"].includes(key)) {
    return "chip chip-ok";
  }
  return "chip";
}

/** Reject and suppress require a non-empty human reason; accept does not. */
export function reviewNeedsReason(action: "accept" | "reject" | "suppress"): boolean {
  return action === "reject" || action === "suppress";
}

export function reviewReasonValid(action: "accept" | "reject" | "suppress", reason: string): boolean {
  if (!reviewNeedsReason(action)) return true;
  return reason.trim().length > 0;
}

/**
 * The workspace tab a release blocker belongs to, and whether its `subject_id` is a record the tab
 * selects. A blocker names a record id, so the gate can be read as a to-do list instead of a wall
 * of prose the reader has to search for.
 */
export function gateBlockerTarget(code: unknown): {
  tab: string;
  label: string;
  opensRecord: boolean;
} | null {
  switch (String(code ?? "")) {
    case "open_high_risk":
      return { tab: "risks", label: "Risks", opensRecord: true };
    case "expired_acceptance":
      return { tab: "risks", label: "Risks", opensRecord: true };
    case "open_high_finding":
      return { tab: "findings", label: "Findings", opensRecord: true };
    case "unverified_control":
      return { tab: "controls", label: "Controls", opensRecord: true };
    case "pending_candidate":
      return { tab: "candidates", label: "Review", opensRecord: true };
    default:
      // A code this build does not know is still worth showing: it is reported without a link
      // rather than silently dropped, so a newer server's blocker is never hidden.
      return null;
  }
}

/** Whether a submitted breakdown can be scored, per method, and the override has a reason. */
export function riskOverrideValid(breakdown: RiskBreakdown, reason: string): boolean {
  return riskBreakdownValid(breakdown) && reason.trim().length > 0;
}

/** Whether a submitted breakdown is complete and inside its own method's ranges. */
export function riskBreakdownValid(breakdown: RiskBreakdown): boolean {
  switch (breakdown.method) {
    case "dread": {
      const values = breakdown.factors;
      return (
        values.length === DREAD_FACTORS.length &&
        DREAD_FACTORS.every((factor) => values.some((row) => row.factor === factor)) &&
        values.every(
          (row) => Number.isInteger(row.value) && row.value >= 1 && row.value <= 10,
        ) &&
        new Set(values.map((row) => row.factor)).size === DREAD_FACTORS.length
      );
    }
    case "matrix":
      // The axes belong to the model, which the client has; the engine re-checks them and rejects
      // rather than clamps.
      return (
        Number.isInteger(breakdown.likelihood) &&
        Number.isInteger(breakdown.impact) &&
        breakdown.likelihood >= 1 &&
        breakdown.impact >= 1
      );
    case "cvss_31":
      // The metric keys are the server's; a client only checks that each one carries a value, so a
      // new metric does not have to be mirrored here before it can be submitted. The ranges are the
      // engine's to enforce, and it rejects rather than clamps.
      return CVSS31_METRICS.every(([key]) => String(breakdown[key] ?? "").length > 0);
  }
}

/** The DREAD total a breakdown adds up to, for previewing the band before it is saved. */
export function riskBreakdownTotal(breakdown: RiskBreakdown): number {
  if (breakdown.method !== "dread") return 0;
  return breakdown.factors.reduce(
    (total, row) => total + (Number.isFinite(row.value) ? row.value : 0),
    0,
  );
}

/** The band a total reads as under the active ladder. The last band is open-ended. */
export function riskLevelFor(total: number, bands: Array<{ max: number; level: string }>): string {
  const ladder = bands.length
    ? bands
    : [
        { max: 14, level: "low" },
        { max: 24, level: "medium" },
        { max: 30, level: "high" },
        { max: Number.MAX_SAFE_INTEGER, level: "critical" },
      ];
  return ladder.find((band) => total <= band.max)?.level ?? ladder[ladder.length - 1].level;
}

/**
 * How a stored breakdown reads in a table cell or a report line:
 * `D8 R6 E7 A5 X4` for DREAD, `L4 x I3` for the matrix, `AV:N/AC:L/...` for CVSS.
 */
export function breakdownSummary(breakdown: RiskBreakdown | undefined): string {
  if (!breakdown) return "—";
  switch (breakdown.method) {
    case "dread":
      return breakdown.factors
        .map((row) => `${row.factor.charAt(0).toUpperCase()}${row.value}`)
        .join(" ");
    case "matrix":
      return `L${breakdown.likelihood} x I${breakdown.impact}`;
    case "cvss_31":
      return CVSS31_METRICS.map(
        ([key, abbreviation]) => `${abbreviation}:${cvssCode(key, String(breakdown[key] ?? ""))}`,
      ).join("/");
  }
}

/** The single-letter vector code for a metric value, so a CVSS breakdown reads as a vector. */
export function cvssCode(key: string, value: string): string {
  const codes: Record<string, Record<string, string>> = {
    attack_vector: { network: "N", adjacent: "A", local: "L", physical: "P" },
    attack_complexity: { low: "L", high: "H" },
    privileges_required: { none: "N", low: "L", high: "H" },
    user_interaction: { none: "N", required: "R" },
    scope: { unchanged: "U", changed: "C" },
    confidentiality: { none: "N", low: "L", high: "H" },
    integrity: { none: "N", low: "L", high: "H" },
    availability: { none: "N", low: "L", high: "H" },
  };
  return codes[key]?.[value] ?? "?";
}

/**
 * Reads a pasted CVSS v3.1 vector, e.g. `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`, into the
 * eight metric values the server's breakdown holds.
 *
 * The engine is the authority on scoring and re-validates on submit, but a form that only accepts
 * a vector by hand-typing eight selects is needlessly slow, so this mirrors the engine's reader:
 * same case-insensitive header and codes, same requirement that every metric appears exactly once.
 * It returns an error string rather than guessing, so a half-typed vector never silently becomes a
 * different one.
 */
export function parseCvssVector(
  vector: string,
): { ok: true; values: Record<string, string> } | { ok: false; error: string } {
  const text = vector.trim();
  if (!text) return { ok: false, error: "Paste a vector first" };
  const separator = text.search(/[/:]/);
  if (separator < 0 || text.slice(0, separator).toUpperCase() !== "CVSS") {
    return { ok: false, error: "A CVSS vector starts with CVSS:3.1/" };
  }
  const remainder = text.slice(separator + 1);
  const slash = remainder.indexOf("/");
  if (slash < 0) return { ok: false, error: "A CVSS vector starts with CVSS:3.1/" };
  const version = remainder.slice(0, slash).trim();
  if (version !== "3.1" && version !== "3.0") {
    return { ok: false, error: `CVSS ${version} is not supported; use 3.1` };
  }
  const values: Record<string, string> = {};
  for (const part of remainder.slice(slash + 1).split("/")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const colon = trimmed.indexOf(":");
    if (colon < 0) return { ok: false, error: `${trimmed} is not a metric:value pair` };
    const abbreviation = trimmed.slice(0, colon).trim().toUpperCase();
    const code = trimmed.slice(colon + 1).trim().toUpperCase();
    const metric = CVSS31_METRICS.find(([, short]) => short === abbreviation);
    if (!metric) return { ok: false, error: `${abbreviation} is not a CVSS v3.1 metric` };
    const [key, , accepted] = metric;
    const value = accepted.find((option) => cvssCode(key, option) === code);
    if (!value) {
      return { ok: false, error: `${code} is not a CVSS v3.1 value for ${abbreviation}` };
    }
    if (values[key] !== undefined) {
      return { ok: false, error: `${abbreviation} appears more than once` };
    }
    values[key] = value;
  }
  const missing = CVSS31_METRICS.filter(([key]) => values[key] === undefined).map(
    ([, short]) => short,
  );
  if (missing.length) return { ok: false, error: `The vector is missing ${missing.join(", ")}` };
  return { ok: true, values };
}

/** A stored row's score as a reader expects it: a CVSS base score is in tenths. */
export function riskScoreText(method: string, score: number): string {
  return method === "cvss_31" ? (score / 10).toFixed(1) : String(score);
}

/** The bands every method's ladder is built from, ordered low → high. */
export const RISK_LEVELS = ["low", "medium", "high", "critical"] as const;

/**
 * The statuses that mean "this is no longer open work", mirroring the release gate's own list
 * (`RISK_CLOSED` in `src/engines/gate.rs`). A risk in one of them is settled whatever its band.
 */
export const RISK_CLOSED_STATUSES = [
  "mitigated",
  "verified",
  "accepted",
  "false_positive",
  "rejected",
] as const;

/** Whether a risk's band reaches `threshold` or above, on the platform's low→critical order. */
export function riskAtOrAbove(level: unknown, threshold: string): boolean {
  const rank = (value: string) => RISK_LEVELS.indexOf(value as (typeof RISK_LEVELS)[number]);
  const actual = rank(String(level ?? ""));
  const wanted = rank(threshold);
  if (actual < 0 || wanted < 0) return false;
  return actual >= wanted;
}

/**
 * Whether a risk's band reaches `threshold` or above, on the release gate's info→critical
 * order (`SEVERITIES` in `src/engines/gate.rs`). A policy may name `info`, which sits below
 * every risk band, so every known band reaches it.
 */
function gateBandAtOrAbove(level: unknown, threshold: string): boolean {
  const order: readonly string[] = GATE_SEVERITIES;
  const actual = order.indexOf(String(level ?? ""));
  const wanted = order.indexOf(threshold);
  if (actual < 0 || wanted < 0) return false;
  return actual >= wanted;
}

/**
 * Whether a risk is one the release gate would refuse over, judged by the model's own release
 * policy: the same stored policy the gate endpoint and the publish transition use. Without a
 * policy the platform defaults apply (`high`, no numeric floor, expired acceptances block).
 *
 * The checks follow `gate::evaluate`: an acceptance past its review date blocks whatever its
 * band while the policy fails on expired acceptances; a settled risk never blocks otherwise;
 * an open risk blocks when its band reaches `fail_on_level` or its score reaches
 * `fail_on_risk_score`.
 *
 * The policy is only read when it is an object, so the function can still be passed straight
 * to `Array.filter`, which hands the row index in as the second argument.
 */
export function riskBlocksRelease(
  row: {
    level?: unknown;
    status?: unknown;
    accept_expires_at?: unknown;
    final_score?: unknown;
  },
  policy?: GatePolicy,
): boolean {
  const bar =
    policy && typeof policy === "object" ? policy : defaultGatePolicy();
  if (bar.fail_on_expired_acceptance && expiredAcceptanceDate(row.status, row.accept_expires_at)) {
    return true;
  }
  const status = String(row.status ?? "");
  if ((RISK_CLOSED_STATUSES as readonly string[]).includes(status)) return false;
  if (gateBandAtOrAbove(row.level, bar.fail_on_level)) return true;
  return (
    bar.fail_on_risk_score !== null &&
    typeof row.final_score === "number" &&
    row.final_score >= bar.fail_on_risk_score
  );
}

/**
 * Narrows a risk list to a scoring method and to the rows that block the release. `all` is the
 * unfiltered choice for the method; `blockingOnly` keeps only the rows the gate refuses under
 * the model's release policy (the platform defaults when none is given).
 */
export function filterRisks<T extends { level?: unknown; scoring_method?: unknown; status?: unknown }>(
  rows: T[],
  method: string,
  blockingOnly: boolean,
  policy?: GatePolicy,
): T[] {
  return rows.filter(
    (row) =>
      (method === "all" || String(row.scoring_method ?? "") === method) &&
      (!blockingOnly || riskBlocksRelease(row, policy)),
  );
}

/** The distinct scoring methods a risk list actually contains, for a filter's options. */
export function riskMethodsPresent(rows: Array<{ scoring_method?: unknown }>): string[] {
  return Array.from(new Set(rows.map((row) => String(row.scoring_method ?? ""))))
    .filter((method) => method.length > 0)
    .sort();
}

/** How a risk list can be ordered, and which order each one is most useful in. */
export const RISK_SORT_KEYS = ["score", "level", "title", "updated", "status"] as const;
export type RiskSortKey = (typeof RISK_SORT_KEYS)[number];
export type SortDirection = "asc" | "desc";

/**
 * The direction a sort key is most useful in when first chosen. Worst-first for the two severity
 * keys, because the question in front of a release is "what is most dangerous"; A–Z for a title,
 * because a list is scanned by name; newest-first for an update, because the recent edits are the
 * ones in flux.
 */
export function defaultSortDirection(key: RiskSortKey): SortDirection {
  switch (key) {
    case "score":
    case "level":
    case "updated":
      return "desc";
    case "title":
    case "status":
      return "asc";
  }
}

/** The rank of a risk band, so bands can be ordered worst-last. An unknown band sorts lowest. */
function riskLevelRank(level: unknown): number {
  const index = RISK_LEVELS.indexOf(String(level ?? "") as (typeof RISK_LEVELS)[number]);
  return index < 0 ? -1 : index;
}

/**
 * Orders a risk list for display. The comparison is total and stable, so two rows that tie keep
 * their relative order instead of shuffling between renders, and the input array is never mutated.
 */
export function sortRisks<
  T extends {
    title?: unknown;
    level?: unknown;
    status?: unknown;
    scoring_method?: unknown;
    final_score?: unknown;
    updated_at?: unknown;
  },
>(rows: T[], key: RiskSortKey, direction: SortDirection): T[] {
  const sign = direction === "asc" ? 1 : -1;
  // A CVSS total is stored in tenths, so comparing the raw numbers across methods would rank
  // a 9.8 (98) above a DREAD 50. The comparison is on the number as stored, which is the only
  // thing the row actually states; the band column is what to sort by across methods.
  const value = (row: T): number | string => {
    switch (key) {
      case "score":
        return typeof row.final_score === "number" ? row.final_score : 0;
      case "level":
        return riskLevelRank(row.level);
      case "title":
        return String(row.title ?? "").toLowerCase();
      case "updated":
        return String(row.updated_at ?? "");
      case "status":
        return String(row.status ?? "");
      default:
        return 0;
    }
  };
  return rows
    .map((row, index) => ({ row, index }))
    .sort((left, right) => {
      const a = value(left.row);
      const b = value(right.row);
      if (a < b) return -1 * sign;
      if (a > b) return 1 * sign;
      // Ties keep the order the API sent them in, which is worst-score-first.
      return left.index - right.index;
    })
    .map((entry) => entry.row);
}

export const RISK_TREAT_STRATEGIES = ["mitigate", "accept", "avoid", "transfer", "reject"] as const;
export const RISK_STATUSES = [
  "open",
  "in_review",
  "treatment_planned",
  "mitigated",
  "verified",
  "accepted",
  "false_positive",
  "rejected",
  "deferred",
] as const;
export const CONTROL_VERIFY_RESULTS = ["pass", "partial", "fail"] as const;
export const CONTROL_STATUSES = [
  "not_implemented",
  "partially_implemented",
  "implemented",
  "verified",
  "not_applicable",
  "failed",
] as const;
export const REMEDIATION_STATUSES = ["open", "in_progress", "done", "cancelled"] as const;
export const FINDING_STATUSES = ["open", "in_progress", "resolved", "accepted_risk", "closed"] as const;
export const THREAT_STATUSES = ["open", "in_progress", "mitigated", "accepted", "closed"] as const;
export const CANDIDATE_SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;

export function candidateSeverityValid(value: string): boolean {
  return (CANDIDATE_SEVERITIES as readonly string[]).includes(value.trim());
}

export function riskStatusValid(value: string): boolean {
  return (RISK_STATUSES as readonly string[]).includes(value.trim());
}

/** Accepting a risk needs a human reason on both the treat and status paths. */
export function riskAcceptNeedsReason(strategyOrStatus: string): boolean {
  const key = strategyOrStatus.trim();
  return key === "accept" || key === "accepted";
}

export function riskAcceptReasonValid(strategyOrStatus: string, notes: string): boolean {
  if (!riskAcceptNeedsReason(strategyOrStatus)) return true;
  return notes.trim().length > 0;
}

export function prettyStatus(value: string) {
  return value.replaceAll("_", " ");
}

export function assetElementIds(row: Record<string, unknown>): string[] {
  try {
    const props = JSON.parse(String(row.properties_json ?? "{}")) as { element_ids?: unknown };
    if (!Array.isArray(props.element_ids)) return [];
    return props.element_ids.map((id) => String(id)).filter(Boolean);
  } catch {
    return [];
  }
}

const TRANSITIONS: Record<string, { next: string; label: string }> = {
  draft: { next: "in_review", label: "Send to review" },
  in_review: { next: "approved", label: "Approve" },
  approved: { next: "published", label: "Publish" },
  published: { next: "archived", label: "Archive" },
  archived: { next: "draft", label: "Reopen as draft" },
};

export function nextTransition(status: string) {
  return TRANSITIONS[status] ?? null;
}

export function publishBlocked(
  next: string | undefined,
  issues: Array<{ level?: string; code?: string }> | undefined,
): string | null {
  if (next !== "published" || !issues) return null;
  const codes = [
    ...new Set(
      issues
        .filter((issue) => issue.level === "error")
        .map((issue) => issue.code)
        .filter((code): code is string => Boolean(code)),
    ),
  ].sort();
  if (codes.length === 0) {
    return issues.some((issue) => issue.level === "error") ? "Validation errors block publish" : null;
  }
  return `Validation errors block publish: ${codes.join(", ")}`;
}
