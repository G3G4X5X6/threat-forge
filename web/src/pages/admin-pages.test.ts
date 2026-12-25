import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const dir = dirname(fileURLToPath(import.meta.url));
const read = (name: string) => readFileSync(join(dir, name), "utf8");
const layout = read("AdminPage.tsx");
const audit = read("admin/AuditSection.tsx");
const teams = read("admin/TeamsSection.tsx");
const app = read("../App.tsx");
const api = read("../api.ts");

describe("Administration organization audit", () => {
  it("lists org audit events with action and resource filters", () => {
    expect(audit).toContain("OrgAuditPanel");
    expect(audit).toContain("Organization audit");
    expect(audit).toContain("Org audit action filter");
    expect(audit).toContain("Org audit resource type filter");
    expect(audit).toContain("audit.read");
    expect(api).toContain("resource_type");
    expect(api).toMatch(/audit:\s*\([^)]*action/);
  });
});

describe("Administration teams", () => {
  it("manages a roster and says membership grants nothing", () => {
    expect(teams).toContain("function TeamRow");
    expect(teams).toContain("Membership grants no permissions");
    expect(teams).toContain("Remove");
    expect(api).toMatch(/teamMembers:\s*\(teamId: string\)/);
    expect(api).toMatch(/removeTeamMember:\s*\(teamId: string, userId: string\)/);
    // Joining a team must not send a role: teams are not an authorization scope.
    expect(api).toMatch(/addTeamMember:[\s\S]{0,160}JSON\.stringify\(\{ user_id: userId \}\)/);
  });
});

describe("Administration sections", () => {
  it("gives every section its own route and redirects /admin to the first one", () => {
    expect(app).toContain('path="/admin"');
    expect(app).toContain('path="/admin/:section"');
    expect(app).toContain("DEFAULT_ADMIN_SECTION");
    expect(layout).toContain("useParams");
    expect(layout).toContain("DEFAULT_ADMIN_SECTION");
    // An unknown or stale section must land somewhere real, not render blank.
    expect(layout).toMatch(/<Navigate to=\{`\/admin\/\$\{DEFAULT_ADMIN_SECTION\}`\} replace \/>/);
  });

  it("moves between sections with real links that mark the current page", () => {
    expect(layout).toContain("<NavLink");
    expect(layout).toContain('aria-label="Administration sections"');
    expect(layout).toMatch(/to=\{`\/admin\/\$\{item\.id\}`\}/);
    expect(layout).toContain("ADMIN_SECTIONS.map");
  });

  it("keeps the layout free of panel bodies so no section can grow it back", () => {
    expect(layout).not.toContain("useMutation");
    expect(layout).not.toContain("<table");
    expect(layout.split("\n").length).toBeLessThan(200);
  });
});

describe("Administration access", () => {
  it("loads the permissions catalog when creating a custom role", () => {
    const access = read("admin/AccessSection.tsx");
    expect(access).toContain("client.permissions");
    expect(access).toContain("Permission ");
    expect(access).toContain("Pick at least one permission");
    expect(api).toMatch(/permissions:\s*\(\)/);
  });

  it("lets dry-run pick a finding or remediation from the inbox", () => {
    const integrations = read("admin/IntegrationsSection.tsx");
    expect(integrations).toContain("findingsInbox");
    expect(integrations).toContain("remediationInbox");
    expect(integrations).toContain('aria-label="Dry-run finding"');
    expect(integrations).toContain('aria-label="Dry-run remediation"');
  });
});
