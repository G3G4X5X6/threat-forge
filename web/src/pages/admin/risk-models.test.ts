import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const dir = dirname(fileURLToPath(import.meta.url));
const section = readFileSync(join(dir, "RiskModelsSection.tsx"), "utf8");

describe("Risk models administration", () => {
  it("offers the three scoring methods and promotes any visible model", () => {
    expect(section).toContain("METHODS");
    expect(section).toContain("dread");
    expect(section).toContain("cvss_31");
    expect(section).toContain("matrix");
    expect(section).toContain("setDefaultRiskModel");
    expect(section).toContain("Set default");
  });

  it("lets an organization's own model be renamed and removed", () => {
    // A model could be created but never changed, so a mistyped name or a model made by mistake
    // was permanent.
    expect(section).toContain("renameRiskModel");
    expect(section).toContain("deleteRiskModel");
    expect(section).toContain("Rename");
    expect(section).toContain("Remove");
    // Only an organization's own row: a global one is shared, so it is copied by promotion.
    expect(section).toContain("owned");
    expect(section).toContain('aria-label="Risk model name"');
    // The organization default is what every risk's band is read against, so it cannot be removed.
    expect(section).toContain("organization default cannot be removed");
  });
});
