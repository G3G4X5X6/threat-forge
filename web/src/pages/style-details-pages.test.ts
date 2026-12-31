import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const dir = dirname(fileURLToPath(import.meta.url));
const read = (name: string) => readFileSync(join(dir, name), "utf8");
const workspace = read("WorkspacePage.tsx");
const integrations = read("admin/IntegrationsSection.tsx");
const access = read("admin/AccessSection.tsx");
const agent = read("workspace/AgentPanel.tsx");
const riskModels = read("admin/RiskModelsSection.tsx");
const teams = read("admin/TeamsSection.tsx");
const queryError = read("../components/QueryError.tsx");
const findingsQueues = [
  ["findings/FindingsSection.tsx", "findings", "visibleFindings.length === 0"],
  ["findings/RisksSection.tsx", "risks", "(risks.data ?? []).length === 0"],
  ["findings/ControlsSection.tsx", "controls", "(controls.data ?? []).length === 0"],
  ["findings/RemediationSection.tsx", "remediation", "unfinished.length === 0"],
  ["findings/CandidatesSection.tsx", "candidates", "(candidates.data ?? []).length === 0"],
] as const;

describe("frontend style and detail consistency (2.0.47)", () => {
  it("keeps a Findings Center queue from saying it is empty while it is still loading", () => {
    for (const [file, query, empty] of findingsQueues) {
      const source = read(file);
      expect(source, file).toContain(`{!${query}.isLoading && ${empty} ? (`);
      expect(source, file).not.toContain(`{${empty} ? (`);
    }
  });

  it("shows a loading row instead of an empty message on workspace tables that load late", () => {
    for (const [query, text] of [
      ["listed", "Loading reports…"],
      ["revisions", "Loading revisions…"],
      ["snapshots", "Loading snapshots…"],
      ["assets", "Loading assets…"],
      ["dataObjects", "Loading data objects…"],
      ["threats", "Loading threat library…"],
      ["controls", "Loading control catalog…"],
    ] as const) {
      expect(workspace, text).toContain(`{${query}.isLoading && (`);
      expect(workspace, text).toContain(text);
    }
    expect(workspace).toContain("Loading evidence…");
    expect(workspace).toContain("No evidence matches this filter.");
    // A failed load shows its error, not "No … yet".
    expect(workspace).toContain("{!listed.isLoading && !listed.isError && (listed.data ?? []).length === 0 && (");
    expect(workspace).toContain("{!assets.isLoading && !assets.isError && (assets.data ?? []).length === 0 && (");
  });

  it("uses the shared display heading role for every panel title", () => {
    expect(workspace).toContain('<h2 className="display panel-title">Security requirements</h2>');
    expect(workspace).not.toContain('<h2 className="panel-title">');
    expect(workspace).toContain('<h3 className="display subpanel-title">Attack paths</h3>');
    expect(integrations).not.toContain('className="panel-title"');
    expect(integrations.match(/<h3 className="display subpanel-title">/g)).toHaveLength(3);
    // The requirements lead paragraph is body copy, not a 22px heading.
    expect(workspace).not.toContain('<p className="panel-title-sub">');
  });

  it("marks record removal with the shared danger button", () => {
    expect(workspace).toMatch(/className="btn btn-danger"[\s\S]{0,120}Remove exception/);
    expect(workspace).toMatch(/className="btn btn-danger"[\s\S]{0,300}aria-label="Remove evidence"/);
    expect(workspace).toMatch(/className="btn btn-danger"[\s\S]{0,200}removeAsset\.mutate/);
    expect(workspace).toMatch(/className="btn btn-danger"[\s\S]{0,200}removeData\.mutate/);
    expect(riskModels).toMatch(/className="btn btn-danger"[\s\S]{0,400}m\.is_default === true/);
  });

  it("names filter inputs for assistive technology and says what they filter", () => {
    expect(workspace).toContain('aria-label="Filter candidates"');
    expect(workspace).toContain('aria-label={kind === "threat" ? "Filter threats" : "Filter scenarios"}');
    expect(workspace).toContain('aria-label="Filter analysis runs"');
    expect(workspace).not.toContain('placeholder="Filter"');
  });

  it("shows asset classes as words instead of raw stored values", () => {
    const assetClassOptions = workspace.match(/\{prettyStatus\(value\)\}/g) ?? [];
    expect(assetClassOptions.length).toBeGreaterThanOrEqual(4);
    expect(workspace).not.toMatch(/third_party[\s\S]{0,200}<option key=\{value\} value=\{value\}>\s*\{value\}/);
    expect(workspace.match(/\{prettyStatus\(value\)\}/g)?.length ?? 0).toBeGreaterThanOrEqual(4);
  });

  it("replaces one-off inline styles with shared classes", () => {
    for (const source of [workspace, integrations, access, agent]) {
      expect(source).not.toContain("style={{");
    }
    expect(access).toContain('className="stack permission-list"');
    expect(access).toContain('className="row check-row"');
    expect(integrations).toContain("pre-compact");
    expect(agent).toContain("pre-compact");
    expect(workspace).not.toContain("attack-paths panel");
  });

  it("gives loading text a status role and keeps Retry from submitting a form", () => {
    expect(workspace).toContain('<div className="busy" role="status" aria-busy="true">Reasoning paths…</div>');
    expect(teams).toContain('role="status" aria-busy="true">Loading members…</span>');
    expect(queryError).toContain('<button className="btn empty-action" type="button" onClick={onRetry}>');
  });
  it("separates the Integrations description, form, and connector sections", () => {
    expect(integrations).toContain('<section className="admin-block stack-lg">');
  });
});
