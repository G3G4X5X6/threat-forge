import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const dir = dirname(fileURLToPath(import.meta.url));
const workspace = readFileSync(join(dir, "WorkspacePage.tsx"), "utf8");
const api = readFileSync(join(dir, "../api.ts"), "utf8");

const PAGES: readonly string[] = [
  "WorkspacePage.tsx",
  "AdminPage.tsx",
  "ProjectsPage.tsx",
  "FindingsCenterPage.tsx",
  // Administration is one file per section, so the markup contracts below follow the
  // panels into `admin/` rather than losing coverage when they left AdminPage.
  "admin/OrganizationSection.tsx",
  "admin/UsersSection.tsx",
  "admin/TeamsSection.tsx",
  "admin/AccessSection.tsx",
  "admin/CatalogsSection.tsx",
  "admin/LibrariesSection.tsx",
  "admin/RiskModelsSection.tsx",
  "admin/RulesSection.tsx",
  "admin/ReportsSection.tsx",
  "admin/AttackSection.tsx",
  "admin/IntegrationsSection.tsx",
  "admin/RetentionSection.tsx",
  "admin/AuditSection.tsx",
  // The Findings Center is likewise one file per queue.
  "findings/CandidatesSection.tsx",
  "findings/ControlsSection.tsx",
  "findings/RisksSection.tsx",
  "findings/FindingsSection.tsx",
  "findings/RemediationSection.tsx",
];
const pageSources = PAGES.map((name) => [name, readFileSync(join(dir, name), "utf8")] as const);

describe("page markup contracts", () => {
  it("wraps every table so wide tables scroll instead of clipping", () => {
    for (const [name, source] of pageSources) {
      const tables = source.match(/<table className="table">/g)?.length ?? 0;
      const wraps = source.match(/<div className="table-wrap">/g)?.length ?? 0;
      expect(wraps, `${name}: ${tables} tables but ${wraps} wrappers`).toBe(tables);
      // Every table must be the direct child of a wrapper.
      for (const match of source.matchAll(/<table className="table">/g)) {
        const before = source.slice(Math.max(0, match.index - 80), match.index);
        expect(before, `${name}: unwrapped table near offset ${match.index}`).toMatch(
          /<div className="table-wrap">\s*$/,
        );
      }
    }
  });

  it("scopes every table header column", () => {
    for (const [name, source] of pageSources) {
      const headers = source.match(/<th(?=[\s/>])(?![^>]*scope=)[^>]*>/g) ?? [];
      expect(headers, `${name}: unscoped headers ${headers.join(", ")}`).toEqual([]);
    }
  });

  it("keeps div tags balanced per component so a JSX tree cannot silently nest wrong", () => {
    for (const [name, source] of pageSources) {
      const lines = source.split("\n");
      const starts: Array<{ line: number; name: string }> = [];
      lines.forEach((line, index) => {
        // A section file's only component is its default export, so the guard has to
        // read both forms or a single-component file would go unchecked.
        if (/^(export default )?function [A-Z]/.test(line)) {
          starts.push({
            line: index + 1,
            name: line.replace(/^(export default )?function ([A-Za-z]+).*/, "$2"),
          });
        }
      });
      starts.forEach((start, index) => {
        const end = index + 1 < starts.length ? starts[index + 1].line - 1 : lines.length;
        const body = lines.slice(start.line - 1, end).join("\n");
        const open = body.match(/<div\b/g)?.length ?? 0;
        const close = body.match(/<\/div>/g)?.length ?? 0;
        expect(open, `${name}/${start.name}: ${open} <div> vs ${close} </div>`).toBe(close);
      });
    }
  });

  it("spans each placeholder row across exactly its table's columns", () => {
    for (const [name, source] of pageSources) {
      const lines = source.split("\n");
      lines.forEach((line, index) => {
        const match = line.match(/<td colSpan=\{(\d+)\} className="empty-row">/);
        if (!match) return;
        // Walk back to the table this cell belongs to, then count its header cells.
        let table = index;
        while (table >= 0 && !lines[table].includes('<table className="table">')) table -= 1;
        let columns = 0;
        for (let cursor = table; cursor < lines.length && !lines[cursor].includes("</thead>"); cursor += 1) {
          columns += (lines[cursor].match(/<th\b/g) ?? []).length;
        }
        expect(
          Number(match[1]),
          `${name} line ${index + 1}: colSpan=${match[1]} but the table has ${columns} columns`,
        ).toBe(columns);
      });
    }
  });
});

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
    // The label carries a pending state, so match the text it renders.
    expect(workspace).toMatch(/`Remove \$\{kind\}`/);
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
    const guardMatch = workspace.match(/if \(!selected\) \{\s*return \(\s*<aside className="inspector"/);
    const guard = guardMatch?.index ?? -1;
    expect(hook).toBeGreaterThan(-1);
    expect(guard).toBeGreaterThan(-1);
    expect(hook).toBeLessThan(guard);
  });
});
