import { REMEDIATION_STATUSES } from "./copy";

export type RemediationStatus = (typeof REMEDIATION_STATUSES)[number];

/** `all` plus every remediation status, in the order the filter lists them. */
export const REMEDIATION_STATUS_FILTERS = ["all", ...REMEDIATION_STATUSES] as const;

export type RemediationStatusFilter = (typeof REMEDIATION_STATUS_FILTERS)[number];

/** Tasks whose status matches the filter; `all` keeps every task. */
export function filterRemediationByStatus<T extends Record<string, unknown>>(
  rows: readonly T[],
  filter: RemediationStatusFilter,
): T[] {
  if (filter === "all") return [...rows];
  return rows.filter((row) => String(row.status ?? "").trim().toLowerCase() === filter);
}

/** Unfinished work, the same pair the Findings Center remediation queue treats as unfinished. */
function isUnfinished(status: unknown): boolean {
  const key = String(status ?? "").trim().toLowerCase();
  return key === "open" || key === "in_progress";
}

/**
 * True when an `open` or `in_progress` task has a due date before today. Dates compare as
 * `YYYY-MM-DD` text against the UTC day, the way acceptance and suppression expiry compare, so a
 * task due today is not overdue. A `done` or `cancelled` task is never overdue.
 */
export function remediationOverdue(
  status: unknown,
  dueAt: unknown,
  today: string = new Date().toISOString().slice(0, 10),
): boolean {
  if (!isUnfinished(status)) return false;
  if (typeof dueAt !== "string") return false;
  const due = dueAt.trim().slice(0, 10);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(due)) return false;
  return due < today;
}

/** The title a new task gets for a finding, matching the Findings tab's "Open remediation task". */
export function defaultRemediationTitle(findingTitle: unknown): string {
  const title = String(findingTitle ?? "").trim();
  return title ? `Remediate ${title}` : "";
}

/**
 * The title to show after the finding changes: a blank title, or one still equal to the previous
 * finding's suggestion, follows the new finding; a title the analyst typed is kept.
 */
export function nextRemediationTitle(
  current: string,
  previousSuggestion: string,
  nextSuggestion: string,
): string {
  if (!current.trim() || current === previousSuggestion) return nextSuggestion;
  return current;
}
