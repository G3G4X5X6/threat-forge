import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const dir = dirname(fileURLToPath(import.meta.url));
const workspace = readFileSync(join(dir, "WorkspacePage.tsx"), "utf8");
const api = readFileSync(join(dir, "../api.ts"), "utf8");

function section(source: string, startMarker: string, endMarker: string): string {
  const start = source.indexOf(startMarker);
  expect(start, startMarker).toBeGreaterThan(-1);
  const end = source.indexOf(endMarker, start);
  expect(end, endMarker).toBeGreaterThan(start);
  return source.slice(start, end);
}

describe("Security requirements workflow in the workspace", () => {
  const reqSection = section(
    workspace,
    "function SecurityRequirements({ modelId }: { modelId: string }) {",
    "function AssetsData({ modelId }: { modelId: string }) {",
  );

  it("exposes typed PATCH and verify payloads in api.ts", () => {
    expect(api).toContain("export type PatchSecurityRequirementBody = {");
    expect(api).toContain("verification_method?: string;");
    expect(api).toContain("verification_procedure?: string;");
    expect(api).toContain("element_ids?: string[];");
    expect(api).toContain("export type VerifySecurityRequirementBody = {");
    expect(api).toContain("patchSecurityRequirement: (id: string, body: PatchSecurityRequirementBody)");
    expect(api).toContain("verifySecurityRequirement: (id: string, body: VerifySecurityRequirementBody)");
  });

  it("supports editing requirement content, links, elements by name, and verification metadata", () => {
    expect(reqSection).toContain("requirementEditDraft(row)");
    expect(reqSection).toContain("buildRequirementPatch(editDraft)");
    expect(reqSection).toContain('aria-label={"Edit title of " + row.code}');
    expect(reqSection).toContain('aria-label={"Edit statement of " + row.code}');
    expect(reqSection).toContain('aria-label={"Edit rationale of " + row.code}');
    expect(reqSection).toContain('aria-label={"Edit priority of " + row.code}');
    expect(reqSection).toContain('aria-label={"Edit threat of " + row.code}');
    expect(reqSection).toContain('aria-label={"Edit control of " + row.code}');
    expect(reqSection).toContain('aria-label={"Edit verification method of " + row.code}');
    expect(reqSection).toContain('aria-label={"Edit verification procedure of " + row.code}');
    expect(reqSection).toContain('aria-label={"Architecture elements for " + row.code}');
    expect(reqSection).toContain("toggleElementId(editDraft.elementIds, el.id)");
    expect(reqSection).toContain("{el.name}");
  });

  it("records full verification with result, method, procedure, and notes", () => {
    expect(reqSection).toContain("requirementVerifyDraft(row, evidenceCount)");
    expect(reqSection).toContain("buildRequirementVerifyBody(verifyDraft)");
    expect(reqSection).toContain("client.verifySecurityRequirement(id, body)");
    expect(reqSection).toContain('aria-label={"Verification result for " + row.code}');
    expect(reqSection).toContain('aria-label={"Verification method for " + row.code}');
    expect(reqSection).toContain('aria-label={"Verification procedure for " + row.code}');
    expect(reqSection).toContain('aria-label={"Verification notes for " + row.code}');
  });

  it("shows linked requirement elements on the architecture canvas", () => {
    expect(reqSection).toContain("parseRequirementElementIds(row.element_ids_json)");
    expect(reqSection).toContain("setFocusIds(ids)");
    expect(reqSection).toContain('setTab("canvas")');
    expect(reqSection).toContain("Show on canvas");
  });
});

describe("security requirements loading and error states (2.0.48)", () => {
  it("shows a loading indicator and does not claim the list is empty while loading or failed", () => {
    expect(workspace).toContain("Loading security requirements…");
    expect(workspace).toContain(
      "{!requirements.isLoading && !requirements.isError && rows.length === 0 && (",
    );
    expect(workspace).toContain("{rows.length > 0 && (");
    expect(workspace).toContain('<div className="page requirements-page">');
  });
});

describe("security requirements coverage summary (2.0.49)", () => {
  it("does not state coverage counts while the list is loading or failed", () => {
    expect(workspace).toContain(
      "{coverage.data && !requirements.isLoading && !requirements.isError && (",
    );
  });
});
