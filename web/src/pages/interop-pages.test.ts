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
