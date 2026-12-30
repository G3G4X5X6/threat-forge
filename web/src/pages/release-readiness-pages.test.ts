import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const dir = dirname(fileURLToPath(import.meta.url));
const workspace = readFileSync(join(dir, "WorkspacePage.tsx"), "utf8");
const canvas = readFileSync(join(dir, "../canvas/ArchitectureCanvas.tsx"), "utf8");
const findingsInbox = readFileSync(join(dir, "findings/FindingsSection.tsx"), "utf8");

/** The source from a marker up to the next toast/end of that handler, for checking one mutation. */
function handlerAfter(source: string, marker: string, span = 1400): string {
  const start = source.indexOf(marker);
  expect(start, marker).toBeGreaterThan(-1);
  return source.slice(start, start + span);
}

const RELEASE_GATE = 'invalidateQueries({ queryKey: ["release-gate"] })';
const REMODEL = 'invalidateQueries({ queryKey: ["remodel-signals"] })';

describe("Release readiness in the workspace", () => {
  it("asks the release gate in every lifecycle state except archived", () => {
    const query = handlerAfter(workspace, 'queryKey: ["release-gate", modelId, modelStatus]', 300);
    expect(query).toContain('enabled: Boolean(model.data) && modelStatus !== "archived"');
    expect(workspace).not.toContain('enabled: Boolean(model.data) && modelStatus === "approved"');
  });

  it("only lets the gate disable the publish step", () => {
    expect(workspace).toContain(
      'const gateBlock = modelStatus === "approved" && releaseGate.data && !releaseGate.data.allowed',
    );
  });

  it("presents the gate through the status-aware readiness badge", () => {
    expect(workspace).toContain("releaseGateBadge(modelStatus, releaseGate.data)");
    expect(workspace).toContain("{gateBadge.visible && releaseGate.data && (");
    expect(workspace).toContain("{gateBadge.label}");
    expect(workspace).toContain("title={gateBadge.summary}");
    // A blocked badge still lists every blocker, and each one opens its record.
    expect(workspace).toContain("gateBadge.blocked && releaseGate.data.blockers.map");
    expect(workspace).toContain("onSelect={() => openBlocker(blocker.subject_id, blocker.code)}");
  });

  it("links straight to the release policy from the readiness menu", () => {
    const menu = handlerAfter(workspace, "{gateBadge.visible && releaseGate.data && (", 2600);
    expect(menu).toContain("<span>Release policy</span>");
    expect(menu).toContain("onSelect={() => openReleasePolicy()}");
    expect(workspace).toContain('setTab("runs")');
    expect(workspace).toContain('document.getElementById("gate-policy")');
  });

  it("refreshes the release gate after candidate review, control verification and finding status changes", () => {
    expect(handlerAfter(workspace, "const act = useMutation({", 1800)).toContain(RELEASE_GATE);
    expect(handlerAfter(workspace, "const bulk = useMutation({", 1800)).toContain(RELEASE_GATE);
    expect(handlerAfter(workspace, "const verify = useMutation({", 700)).toContain(RELEASE_GATE);
    expect(handlerAfter(workspace, "client.patchFinding(id, { status })", 500)).toContain(RELEASE_GATE);
    expect(findingsInbox).toContain(RELEASE_GATE);
  });

  it("refreshes the release gate after the other changes that move its blockers", () => {
    for (const marker of [
      "const analyze = useMutation({",
      "const applyTemplate = useMutation({",
      "client.commitImportDraft(modelId)",
      "client.deleteRuleException(id)",
      "client.verifyControl(id, {",
      "client.linkControlThreat(id, extraThreatId)",
      "const removeRecord = useMutation({",
      "client.importSarif(modelId, content)",
      "client.rescoreRisk(id, {",
      "client.overrideRisk(id, {",
      "client.restoreSnapshot(id)",
      "client.deleteEvidence(id)",
    ]) {
      expect(handlerAfter(workspace, marker, 1600), marker).toContain(RELEASE_GATE);
    }
    expect(canvas).toContain(RELEASE_GATE);
  });

  it("refreshes the re-model advice after architecture, import, template, restore and analysis changes", () => {
    for (const marker of [
      "const analyze = useMutation({",
      "const applyTemplate = useMutation({",
      "client.commitImportDraft(modelId)",
      "client.restoreSnapshot(id)",
    ]) {
      expect(handlerAfter(workspace, marker, 1600), marker).toContain(REMODEL);
    }
    expect(handlerAfter(canvas, "client.saveArchitecture(modelId, toWrite(body))", 700)).toContain(REMODEL);
  });
});
