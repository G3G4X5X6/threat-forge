import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const dir = dirname(fileURLToPath(import.meta.url));
const workspace = readFileSync(join(dir, "WorkspacePage.tsx"), "utf8");
const canvas = readFileSync(join(dir, "../canvas/ArchitectureCanvas.tsx"), "utf8");
const store = readFileSync(join(dir, "../store.ts"), "utf8");

function section(source: string, startMarker: string, endMarker: string): string {
  const start = source.indexOf(startMarker);
  expect(start, startMarker).toBeGreaterThan(-1);
  const end = source.indexOf(endMarker, start);
  expect(end, endMarker).toBeGreaterThan(start);
  return source.slice(start, end);
}

describe("Risk to control to evidence workflow and canvas selection scope", () => {
  const risks = section(
    workspace,
    "function Risks({ modelId }: { modelId: string }) {",
    "function Controls({ modelId }: { modelId: string }) {",
  );
  const controls = section(
    workspace,
    "function Controls({ modelId }: { modelId: string }) {",
    "function Reports({ modelId }: { modelId: string }) {",
  );
  const evidence = section(
    workspace,
    "function EvidencePanel({ modelId }: { modelId: string }) {",
    "function SecurityRequirements({ modelId }: { modelId: string }) {",
  );
  const requirements = section(
    workspace,
    "function SecurityRequirements({ modelId }: { modelId: string }) {",
    "function AssetsData({ modelId }: { modelId: string }) {",
  );
  const domain = section(
    workspace,
    "function DomainWork({ modelId, kind, empty }",
    "function Findings({ modelId }: { modelId: string }) {",
  );
  const libraries = workspace.slice(workspace.indexOf("function Libraries({ modelId }: { modelId: string }) {"));

  it("offers Add control for this threat on a risk linked to a threat and hands it to Controls", () => {
    expect(risks).toContain("Add control for this threat");
    expect(risks).toContain('threatIdOf("risk", selected, catalog)');
    expect(risks).toContain("setControlHandoff({ threatId: linkedThreatId });");
    expect(risks).toContain("setSelectedId(null);");
    expect(risks).toContain('setTab("controls")');
  });

  it("pre-selects the handed-off threat in the Add control toolbar", () => {
    expect(controls).toContain("if (!controlHandoff) return;");
    expect(controls).toContain("setLinkThreatId(controlHandoff.threatId);");
    expect(controls).toContain("setControlHandoff(null);");
    expect(controls).toContain('aria-label="Link threat"');
    expect(controls).toContain("value={linkThreatId}");
  });

  it("attaches evidence to the selected control through the evidence form", () => {
    expect(controls).toContain("Attach evidence");
    expect(controls).toContain('setEvidenceRelate({ type: "control", id: controlId });');
    expect(controls).toContain('setTab("evidence")');
    expect(controls).toContain("Pass requires evidence linked to this control.");
    expect(evidence).toContain("setRelatedType(evidenceRelate.type);");
    expect(evidence).toContain("setRelatedId(evidenceRelate.id);");
    expect(evidence).toContain('<option value="control">Control</option>');
  });

  it("offers Attach evidence when a requirement pass has no linked evidence", () => {
    expect(requirements).toContain('setEvidenceRelate({ type: "requirement", id });');
    expect(requirements).toContain("Attach evidence");
    expect(evidence).toContain('<option value="requirement">Requirement</option>');
  });

  it("refreshes risks and requirements after a control verification", () => {
    const verify = section(controls, "const verify = useMutation({", "const patchControl = useMutation({");
    expect(verify).toContain('queryKey: ["controls", modelId]');
    expect(verify).toContain('queryKey: ["treatment-coverage", modelId]');
    expect(verify).toContain('queryKey: ["control-verifications", selected?.id]');
    expect(verify).toContain('queryKey: ["risks", modelId]');
    expect(verify).toContain('queryKey: ["security-requirements", modelId]');
    expect(verify).toContain('queryKey: ["release-gate"]');
  });

  it("keeps the remembered canvas selection scoped to its model", () => {
    expect(store).toContain("canvasSelectionModelId: string | null;");
    expect(store).toContain("setCanvasSelectionIds: (ids: string[], modelId: string) => void;");
    expect(canvas).toContain("setCanvasSelectionIds(idsOfSelection(selected), modelId)");
    for (const block of [domain, libraries]) {
      expect(block).toContain("canvasSelectionForModel(");
      expect(block).toContain("canvasSelectionModelId,");
    }
  });

  it("resets element picker overrides when the model changes", () => {
    expect(domain).toContain("setNewThreatElements(null);\n  }, [modelId]);");
    expect(libraries).toContain("setLibraryElements(null);\n  }, [modelId]);");
  });

  it("clears the remembered canvas selection on an empty-canvas click and on Escape", () => {
    const pane = section(canvas, "onPaneClick={() => {", "onPaneContextMenu=");
    expect(pane).toContain("setCanvasSelectionIds([], modelId);");
    const escape = section(canvas, 'if (action === "escape") {', "next-stride");
    expect(escape).toContain("setCanvasSelectionIds([], modelId);");
  });

  it("prunes deleted element ids before saving a threat", () => {
    expect(domain).toContain("pruneMissingElementIds(stored, elementOptions)");
    expect(domain).toContain("pruneMissingElementIds(threatElements, elementOptions).kept");
    expect(domain).toContain("no longer exist");
  });
});
