import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const dir = dirname(fileURLToPath(import.meta.url));
const workspace = readFileSync(join(dir, "WorkspacePage.tsx"), "utf8");
const api = readFileSync(join(dir, "../api.ts"), "utf8");

describe("risk treatment coverage", () => {
  it("reads the derived projection from the API", () => {
    expect(api).toContain("treatmentCoverage");
    expect(api).toContain("/treatment-coverage");
    expect(api).toContain("unsupported_mitigation");
    expect(api).toContain("mitigating_controls");
    expect(api).toContain("verified_controls");
  });

  it("shows mitigating controls per risk and names an unbacked mitigation", () => {
    expect(workspace).toContain('queryKey: ["treatment-coverage", modelId]');
    expect(workspace).toContain("Mitigating controls are not loaded yet.");
    expect(workspace).toContain("nothing implements it");
    expect(workspace).toContain("none — mitigation unbacked");
  });

  it("refreshes the projection when a risk or a control changes", () => {
    // The endpoint reads risk_treatments and control_implementations, so both mutations must
    // invalidate it or the table would show a stale treatment state.
    const invalidations =
      workspace.match(/queryKey: \["treatment-coverage", modelId\]/g) ?? [];
    expect(invalidations.length).toBeGreaterThan(2);
  });
});
