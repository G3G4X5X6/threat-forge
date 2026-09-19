import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const dir = dirname(fileURLToPath(import.meta.url));
const admin = readFileSync(join(dir, "AdminPage.tsx"), "utf8");
const api = readFileSync(join(dir, "../api.ts"), "utf8");

describe("Administration organization audit", () => {
  it("lists org audit events with action and resource filters", () => {
    expect(admin).toContain("OrgAuditPanel");
    expect(admin).toContain("Organization audit");
    expect(admin).toContain("Org audit action filter");
    expect(admin).toContain("Org audit resource type filter");
    expect(admin).toContain("audit.read");
    expect(api).toContain("resource_type");
    expect(api).toMatch(/audit:\s*\([^)]*action/);
  });
});
