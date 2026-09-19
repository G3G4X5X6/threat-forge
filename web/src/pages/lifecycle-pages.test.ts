import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const dir = dirname(fileURLToPath(import.meta.url));
const workspace = readFileSync(join(dir, "WorkspacePage.tsx"), "utf8");
const api = readFileSync(join(dir, "../api.ts"), "utf8");

describe("record lifecycle", () => {
  it("exposes a delete for every core record", () => {
    for (const method of [
      "deleteThreat",
      "deleteScenario",
      "deleteRisk",
      "deleteControl",
      "deleteFinding",
      "deleteRemediation",
      "deleteEvidence",
    ]) {
      expect(api, `${method} is missing`).toContain(`${method}:`);
    }
    for (const path of [
      "/threats/",
      "/scenarios/",
      "/risks/",
      "/controls/",
      "/findings/",
      "/remediation/",
      "/evidence/",
    ]) {
      expect(api, `${path} delete is missing`).toContain(`(id: string) => api<void>(\`${path}\${id}\``);
    }
  });

  it("removes the selected record from the shared inspector for every kind", () => {
    // One inspector serves threats, scenarios, risks, controls, findings and remediation.
    expect(workspace).toMatch(/const removeRecord = useMutation\(/);
    for (const pair of [
      ["threat", "client.deleteThreat"],
      ["scenario", "client.deleteScenario"],
      ["risk", "client.deleteRisk"],
      ["control", "client.deleteControl"],
      ["finding", "client.deleteFinding"],
      ["remediation", "client.deleteRemediation"],
    ]) {
      expect(workspace).toContain(`${pair[0]}: ${pair[1]}`);
    }
    expect(workspace).toContain("Remove {kind}");
  });

  it("removes evidence from the Evidence tab", () => {
    expect(workspace).toMatch(/const removeEvidence = useMutation\(/);
    expect(workspace).toContain("client.deleteEvidence(id)");
    expect(workspace).toContain('aria-label="Remove evidence"');
  });

  it("records a hand-written threat from the Threats tab", () => {
    expect(api).toMatch(/createThreat:\s*\(/);
    expect(workspace).toContain("Record a threat the rules did not find");
    expect(workspace).toContain("Record threat");
    expect(workspace).toMatch(/client\.createThreat\(modelId, \{/);
    // The manual path must not send a library id.
    expect(workspace).toMatch(/title: newThreatTitle\.trim\(\)/);
  });

  it("keeps hooks unconditional in the inspector", () => {
    // `removeRecord` must be declared before the `if (!selected) return …` guard.
    const hook = workspace.indexOf("const removeRecord = useMutation(");
    const guard = workspace.indexOf("if (!selected) {\n    return (\n      <aside className=\"inspector\">");
    expect(hook).toBeGreaterThan(-1);
    expect(guard).toBeGreaterThan(-1);
    expect(hook).toBeLessThan(guard);
  });
});
