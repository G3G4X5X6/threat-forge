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

export function riskOverrideValid(likelihood: number, impact: number, reason: string): boolean {
  return (
    Number.isInteger(likelihood) &&
    Number.isInteger(impact) &&
    likelihood >= 1 &&
    likelihood <= 5 &&
    impact >= 1 &&
    impact <= 5 &&
    reason.trim().length > 0
  );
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
