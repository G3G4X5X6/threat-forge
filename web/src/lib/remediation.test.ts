import { describe, expect, it } from "vitest";
import {
  defaultRemediationTitle,
  filterRemediationByStatus,
  nextRemediationTitle,
  remediationOverdue,
  REMEDIATION_STATUS_FILTERS,
} from "./remediation";
import { useUi } from "../store";

const tasks = [
  { id: "r1", status: "open", due_at: "2026-01-01" },
  { id: "r2", status: "in_progress", due_at: "2026-03-10" },
  { id: "r3", status: "done", due_at: "2026-01-01" },
  { id: "r4", status: "cancelled", due_at: null },
  { id: "r5", status: "Open", due_at: "" },
];

describe("remediation status filtering and overdue detection", () => {
  it("lists all plus every remediation status as filter options", () => {
    expect(REMEDIATION_STATUS_FILTERS).toEqual(["all", "open", "in_progress", "done", "cancelled"]);
  });

  it("filters tasks by status and keeps every task for all", () => {
    expect(filterRemediationByStatus(tasks, "all").map((t) => t.id)).toEqual(["r1", "r2", "r3", "r4", "r5"]);
    expect(filterRemediationByStatus(tasks, "open").map((t) => t.id)).toEqual(["r1", "r5"]);
    expect(filterRemediationByStatus(tasks, "in_progress").map((t) => t.id)).toEqual(["r2"]);
    expect(filterRemediationByStatus(tasks, "done").map((t) => t.id)).toEqual(["r3"]);
    expect(filterRemediationByStatus(tasks, "cancelled").map((t) => t.id)).toEqual(["r4"]);
  });

  it("marks an unfinished task overdue only when its due date is before today", () => {
    const today = "2026-03-10";
    expect(remediationOverdue("open", "2026-03-09", today)).toBe(true);
    expect(remediationOverdue("in_progress", "2026-03-09T00:00:00Z", today)).toBe(true);
    expect(remediationOverdue("open", "2026-03-10", today)).toBe(false);
    expect(remediationOverdue("open", "2026-03-11", today)).toBe(false);
  });

  it("never marks done or cancelled tasks overdue and ignores missing or invalid dates", () => {
    const today = "2026-03-10";
    expect(remediationOverdue("done", "2026-01-01", today)).toBe(false);
    expect(remediationOverdue("cancelled", "2026-01-01", today)).toBe(false);
    expect(remediationOverdue("open", null, today)).toBe(false);
    expect(remediationOverdue("open", "", today)).toBe(false);
    expect(remediationOverdue("open", "soon", today)).toBe(false);
  });

  it("suggests the same default title the Findings tab uses", () => {
    expect(defaultRemediationTitle("SQL injection")).toBe("Remediate SQL injection");
    expect(defaultRemediationTitle("  XSS  ")).toBe("Remediate XSS");
    expect(defaultRemediationTitle("")).toBe("");
    expect(defaultRemediationTitle(undefined)).toBe("");
  });

  it("follows the selected finding unless the analyst typed a title", () => {
    expect(nextRemediationTitle("", "Remediate A", "Remediate B")).toBe("Remediate B");
    expect(nextRemediationTitle("Remediate A", "Remediate A", "Remediate B")).toBe("Remediate B");
    expect(nextRemediationTitle("Patch login", "Remediate A", "Remediate B")).toBe("Patch login");
  });

  it("carries a one-shot remediation handoff in the UI store", () => {
    useUi.getState().setRemediationHandoff({ findingId: "f1", title: "Remediate A" });
    expect(useUi.getState().remediationHandoff).toEqual({ findingId: "f1", title: "Remediate A" });
    useUi.getState().setRemediationHandoff(null);
    expect(useUi.getState().remediationHandoff).toBeNull();
  });
});
