import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const dir = dirname(fileURLToPath(import.meta.url));
const workspace = readFileSync(join(dir, "WorkspacePage.tsx"), "utf8");
const api = readFileSync(join(dir, "../api.ts"), "utf8");
const canvas = readFileSync(join(dir, "../canvas/ArchitectureCanvas.tsx"), "utf8");

function section(source: string, startMarker: string, endMarker: string): string {
  const start = source.indexOf(startMarker);
  expect(start, startMarker).toBeGreaterThan(-1);
  const end = source.indexOf(endMarker, start);
  expect(end, endMarker).toBeGreaterThan(start);
  return source.slice(start, end);
}

describe("Manual and library threats linked to the canvas, scenarios, and risks", () => {
  const domain = section(
    workspace,
    "function DomainWork({ modelId, kind, empty }",
    "function Findings({ modelId }: { modelId: string }) {",
  );
  const libraries = workspace.slice(workspace.indexOf("function Libraries({ modelId }: { modelId: string }) {"));
  expect(libraries.length).toBeGreaterThan(0);
  const risks = section(
    workspace,
    "function Risks({ modelId }: { modelId: string }) {",
    "function Controls({ modelId }: { modelId: string }) {",
  );

  it("remembers the canvas selection while other tabs are open", () => {
    expect(canvas).toContain("setCanvasSelectionIds(idsOfSelection(selected), modelId)");
  });

  it("lets a manual threat pick architecture elements by name and sends them", () => {
    expect(domain).toContain('label="Architecture elements for the new threat"');
    expect(domain).toContain("selected={newThreatPicked}");
    expect(domain).toContain("affected_element_ids: newThreatPicked,");
    expect(domain).toContain("newThreatElements ?? defaultElementSelection(canvasSelectionIds, elementOptions)");
  });

  it("adds library threats through the element picker instead of comma-separated ids", () => {
    expect(libraries).toContain('label="Architecture elements for library threats"');
    expect(libraries).toContain("libraryElements ?? defaultElementSelection(canvasSelectionIds, elementOptions)");
    expect(libraries).toContain("affected_element_ids: libraryPicked.length > 0 ? libraryPicked : undefined,");
    expect(libraries).not.toContain("Affected element ids");
    expect(libraries).not.toContain('split(",")');
  });

  it("edits the architecture elements of an existing threat from its detail", () => {
    expect(api).toContain("affected_element_ids?: string[];");
    expect(domain).toContain('label="Architecture elements for this threat"');
    expect(domain).toContain("onChange={setThreatElements}");
    expect(domain).toContain("pruneMissingElementIds(threatElements, elementOptions).kept");
    expect(domain).toContain("const stored = threatElementIds(threatEdit.affected_element_ids_json);");
    expect(domain).toContain("setThreatElements(kept);");
  });

  it("refreshes threats, re-model advice, and the release gate after threat changes", () => {
    const manual = section(domain, "const addManualThreat = useMutation({", "if (q.isError) {");
    const patch = section(domain, "const patchThreat = useMutation({", "const patchScenario = useMutation({");
    for (const block of [manual, patch]) {
      expect(block).toContain('queryKey: ["threats", modelId]');
      expect(block).toContain('queryKey: ["remodel-signals"]');
      expect(block).toContain('queryKey: ["release-gate"]');
    }
  });

  it("opens the risk form on the threat from Score risk for this threat", () => {
    expect(domain).toContain("Score risk for this threat");
    expect(domain).toContain('target: "risk",');
    expect(domain).toContain('setTab("risks")');
    expect(risks).toContain('threatHandoff.target !== "risk"');
    expect(risks).toContain("setNewThreat(threatHandoff.threatId);");
    expect(risks).toContain("riskTitleForThreat(prev, threatHandoff.threatTitle)");
  });

  it("opens the scenario form on the threat from Add scenario", () => {
    expect(domain).toContain("Add scenario\n");
    expect(domain).toContain('target: "scenario",');
    expect(domain).toContain('setTab("scenarios")');
    expect(domain).toContain('kind !== "scenario" || !threatHandoff || threatHandoff.target !== "scenario"');
    expect(domain).toContain("setNewScenarioThreat(threatHandoff.threatId);");
  });
});
