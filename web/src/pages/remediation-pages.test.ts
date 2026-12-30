import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const dir = dirname(fileURLToPath(import.meta.url));
const workspace = readFileSync(join(dir, "WorkspacePage.tsx"), "utf8");
const store = readFileSync(join(dir, "../store.ts"), "utf8");

function section(source: string, startMarker: string, endMarker: string): string {
  const start = source.indexOf(startMarker);
  expect(start, startMarker).toBeGreaterThan(-1);
  const end = source.indexOf(endMarker, start);
  expect(end, endMarker).toBeGreaterThan(start);
  return source.slice(start, end);
}

describe("Remediation tasks workflow", () => {
  const remediation = section(
    workspace,
    "function Remediation({ modelId }: { modelId: string }) {",
    "function Revisions({ modelId }: { modelId: string }) {",
  );
  const findings = section(
    workspace,
    "function Findings({ modelId }: { modelId: string }) {",
    "function AnalysisPolicyPanel({",
  );
  const inspector = section(workspace, "function WorkInspector({", "function DomainWork({ modelId, kind, empty }");
  const remove = section(inspector, "const removeRecord = useMutation({", "if (!selected) {");
  const domain = section(
    workspace,
    "function DomainWork({ modelId, kind, empty }",
    "function Findings({ modelId }: { modelId: string }) {",
  );

  it("adds a creation toolbar with finding, title, assignee and due date", () => {
    expect(remediation).toContain('aria-label="Add remediation task"');
    expect(remediation).toContain('queryKey: ["findings", modelId]');
    expect(remediation).toContain('aria-label="Remediation finding"');
    expect(remediation).toContain('finding.severity ? " (" + String(finding.severity) + ")" : ""');
    expect(remediation).toContain('aria-label="New remediation title"');
    expect(remediation).toContain('aria-label="New remediation assignee"');
    expect(remediation).toContain('aria-label="New remediation due date"');
    expect(remediation).toContain("Add task");
    expect(remediation).toContain("client.createRemediation(modelId, {");
    expect(remediation).toContain("finding_id: newFindingId,");
    expect(remediation).toContain("disabled={!canCreate || noFindings}");
    expect(remediation).toContain("No findings yet.");
  });

  it("selects the created task and clears the form after creating", () => {
    const create = section(remediation, "const create = useMutation({", "const [status, setStatus]");
    expect(create).toContain("setSelectedId(String(row.id));");
    expect(create).toContain('setNewTitle("");');
    expect(create).toContain('setNewAssignee("");');
    expect(create).toContain('setNewDueAt("");');
    expect(create).toContain('toast("Remediation task added");');
  });

  it("deletes the selected task with the shared inspector's single remove button", () => {
    expect(remediation).toContain("<WorkInspector");
    expect(remediation).toContain('kind="remediation"');
    expect(remediation).not.toContain("client.deleteRemediation");
    expect(remediation).not.toContain("btn-danger");
    expect(remediation).not.toContain("Delete task");
    expect(remove).toContain("remediation: client.deleteRemediation,");
    expect(inspector.match(/className="btn btn-danger"/g)?.length).toBe(1);
    expect(inspector).toContain("onClick={() => removeRecord.mutate(String(selected.id))}");
    expect(remove).toContain('setSelectedId("");');
    expect(remove).toContain("toast(");
  });

  it("refreshes remediation, dashboard and the release gate after create, patch and delete", () => {
    const create = section(remediation, "const create = useMutation({", "const [status, setStatus]");
    const patch = section(remediation, "const patch = useMutation({", "if (q.isError) {");
    expect(remove).toContain('for (const key of ["threats", "scenarios", "risks", "controls", "findings", "remediation"]) {');
    expect(remove).toContain('void qc.invalidateQueries({ queryKey: [key, modelId] });');
    expect(remove).toMatch(/if \(kind === "remediation"\) \{\s*void qc\.invalidateQueries\(\{ queryKey: \["dashboard"\] \}\);/);
    expect(remove).toContain('queryKey: ["release-gate"]');
    for (const block of [create, patch]) {
      expect(block).toContain('queryKey: ["remediation", modelId]');
      expect(block).toContain('queryKey: ["dashboard"]');
      expect(block).toContain('queryKey: ["release-gate"]');
    }
  });

  it("filters the task table by status and labels overdue tasks", () => {
    expect(remediation).toContain('aria-label="Filter remediation by status"');
    expect(remediation).toContain("REMEDIATION_STATUS_FILTERS.map((item) => (");
    expect(remediation).toContain("filterRemediationByStatus(rows, statusFilter)");
    expect(remediation).toContain("{visibleRows.map((t) => (");
    expect(remediation).toContain("remediationOverdue(t.status, t.due_at)");
    expect(remediation).toContain("Overdue</span>");
  });

  it("hands a finding to the Remediation tab without removing the inline create", () => {
    expect(findings).toContain("Open remediation task");
    expect(findings).toContain("View in Remediation");
    expect(findings).toContain("findingId: String(finding.id),");
    expect(findings).toContain("title: defaultRemediationTitle(finding.title),");
    expect(findings).toContain("setSelectedId(null);");
    expect(findings).toContain('setTab("remediation");');
    expect(store).toContain("remediationHandoff: RemediationHandoff | null;");
    expect(store).toContain("setRemediationHandoff: (handoff: RemediationHandoff | null) => void;");
  });

  it("pre-selects the handed-off finding and fills a blank title", () => {
    expect(remediation).toContain("if (!remediationHandoff) return;");
    expect(remediation).toContain("setNewFindingId(remediationHandoff.findingId);");
    expect(remediation).toContain("(current.trim() ? current : remediationHandoff.title)");
    expect(remediation).toContain("setRemediationHandoff(null);");
    expect(remediation).toContain("String(row.finding_id) === handoffFindingId");
  });

  it("keeps unsaved threat status and taxonomy edits when the architecture refetches", () => {
    const statusEffect = section(domain, "setThreatTaxonomy(parseTaxonomy(threatEdit));", "// Element links are pruned separately");
    expect(statusEffect).toContain("}, [kind, threatEdit]);");
    expect(statusEffect).not.toContain("architecture");
    expect(domain).toContain("const elementOptionsKey = JSON.stringify(");
    expect(domain).toContain("}, [kind, threatEdit, architecture.isSuccess, elementOptionsKey, elementOptions]);");
  });
});
