import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const dir = dirname(fileURLToPath(import.meta.url));
const findings = readFileSync(join(dir, "FindingsCenterPage.tsx"), "utf8");
const projects = readFileSync(join(dir, "ProjectsPage.tsx"), "utf8");
const workspace = readFileSync(join(dir, "WorkspacePage.tsx"), "utf8");

describe("Findings Center candidates queue", () => {
  it("lists pending candidates above findings and deep-links to Review", () => {
    expect(findings).toContain('id="candidates"');
    expect(findings).toContain('id="findings"');
    expect(findings).toContain('id="remediation"');
    expect(findings).toContain("No candidates waiting for review.");
    expect(findings).toContain(
      "Organization queue for candidates awaiting review, findings, and open remediation.",
    );
    expect(findings).toContain("candidatesInbox");
    expect(findings).toContain("candidateReviewHref");
    expect(findings).not.toMatch(/\b(accept|reject|suppress)\b/i);
    const candidatesBlock = findings.slice(
      findings.indexOf('id="candidates"'),
      findings.indexOf('id="findings"'),
    );
    expect(candidatesBlock).toContain("Open");
    expect(findings.indexOf('id="candidates"')).toBeLessThan(findings.indexOf('id="findings"'));
  });
});

describe("Projects work hint", () => {
  it("links candidate, finding, and remediation counts to Findings hashes", () => {
    expect(projects).toContain("inboxWorkHint");
    expect(projects).toContain("workHint.href");
    expect(projects).not.toContain("/work");
  });
});

describe("Workspace selected query", () => {
  it("applies selected from the query string to selectedId", () => {
    expect(workspace).toContain('searchParams.get("selected")');
    expect(workspace).toContain("selectedQueryValue");
    expect(workspace).toContain("setSelectedId(selected)");
  });
});
