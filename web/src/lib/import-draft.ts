import type { EntityDiff, Issue } from "../api";

export function changeTally(diff: EntityDiff): { added: number; removed: number; changed: number } {
  return {
    added: diff.added.length,
    removed: diff.removed.length,
    changed: diff.changed.length,
  };
}

export function hasDiff(diff: EntityDiff): boolean {
  const tally = changeTally(diff);
  return tally.added + tally.removed + tally.changed > 0;
}

export function describeTally(kind: string, diff: EntityDiff): string {
  const { added, removed, changed } = changeTally(diff);
  return `${kind} +${added} / -${removed} / ~${changed}`;
}

export function previewLabels(entries: Array<{ label: string }>, limit = 4): string {
  if (entries.length === 0) return "";
  const labels = entries.slice(0, limit).map((entry) => entry.label);
  const extra = entries.length - labels.length;
  return extra > 0 ? `${labels.join(", ")} +${extra} more` : labels.join(", ");
}

export function commitBlockedMessage(canCommit: boolean, issues: Issue[]): string | null {
  if (canCommit) return null;
  const errors = issues.filter((issue) => issue.level === "error").length;
  if (errors === 1) return "Commit is blocked until 1 validation error is fixed.";
  if (errors > 1) return `Commit is blocked until ${errors} validation errors are fixed.`;
  return "Commit is blocked until validation errors are fixed.";
}

export function inventorySummary(summary: { elements: number; flows: number; boundaries: number }): string {
  const unit = (count: number, one: string, many: string) => `${count} ${count === 1 ? one : many}`;
  return `${unit(summary.elements, "element", "elements")}, ${unit(summary.flows, "flow", "flows")}, ${unit(summary.boundaries, "boundary", "boundaries")}`;
}
