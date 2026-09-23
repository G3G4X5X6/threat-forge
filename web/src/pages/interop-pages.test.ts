import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const dir = dirname(fileURLToPath(import.meta.url));
const workspace = readFileSync(join(dir, "WorkspacePage.tsx"), "utf8");
const api = readFileSync(join(dir, "../api.ts"), "utf8");

describe("SARIF export and report PDF", () => {
  it("wires both interop endpoints through the shared download helper", () => {
    expect(api).toContain("export async function apiDownload");
    expect(api).toContain("/findings/export");
    expect(api).toMatch(/exportFindingsSarif:\s*\(id: string\)/);
    expect(api).toMatch(/reportPdf:\s*\(id: string\)/);
    expect(api).toContain("/reports/${id}/pdf");
  });

  it("offers SARIF export next to import and a PDF download for the opened report", () => {
    expect(workspace).toContain("Import SARIF");
    expect(workspace).toContain("Export SARIF");
    expect(workspace).toMatch(/client\.exportFindingsSarif\(modelId\)/);
    expect(workspace).toContain("Download PDF");
    expect(workspace).toMatch(/client\.reportPdf\(/);
  });

  it("disables SARIF export when there is nothing to export", () => {
    expect(workspace).toMatch(/disabled=\{exportSarif\.isPending \|\| rows\.length === 0\}/);
  });
});

describe("validation summary dismissal", () => {
  const strip = workspace.slice(
    workspace.indexOf("function IssueStrip("),
    workspace.indexOf("function CandidateExplanation("),
  );

  it("gives the summary a close control instead of leaving it pinned forever", () => {
    expect(strip).toMatch(/aria-label="Dismiss validation summary"/);
    expect(strip).toMatch(/onClick=\{onClose\}/);
    // Both the passing and the failing summary are dismissible.
    expect(strip.match(/\{close\}/g)).toHaveLength(2);
  });

  it("keeps the close inside the strip's own row so it cannot add height", () => {
    // One row of chrome, not a grid: the close joins the existing chip row.
    expect(strip).not.toMatch(/issue-strip-head|issue-strip-count/);
    expect(workspace).toMatch(/className="kicker issue-strip issue-strip-row"/);
  });

  it("hides the summary on close and brings it back on the next validation run", () => {
    expect(workspace).toMatch(/validate\.data && issueStrip && \(/);
    expect(workspace).toMatch(/onClose=\{\(\) => setIssueStrip\(false\)\}/);
    expect(workspace).toMatch(/setIssues\(data\.issues\);\s*\n\s*setIssueStrip\(true\);/);
  });
});
