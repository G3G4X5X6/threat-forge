import { describe, expect, it } from "vitest";
import type { SecurityRequirementRow } from "../api";
import {
  buildRequirementPatch,
  buildRequirementVerifyBody,
  parseRequirementElementIds,
  requirementEditDraft,
  requirementVerifyDraft,
  toggleElementId,
} from "./security-requirements";

const sampleRow: SecurityRequirementRow = {
  id: "req-1",
  code: "SR-001",
  title: "Unauthenticated API — Enforce Authentication",
  statement: "Require strong authentication for every external API call.",
  rationale: "Accepted candidate from rule rule-auth",
  status: "draft",
  priority: "high",
  threat_id: "thr-1",
  control_implementation_id: "ctrl-1",
  element_ids_json: '["el-api", "el-gw", "el-api"]',
  verification_method: "security_test",
  verification_procedure: "Send unauthenticated request and assert 401.",
  verified_by: null,
  verified_at: null,
};

describe("security requirement helpers", () => {
  it("parses and deduplicates element_ids_json safely", () => {
    expect(parseRequirementElementIds('["el-api", " el-gw ", "el-api", ""]')).toEqual([
      "el-api",
      "el-gw",
    ]);
    expect(parseRequirementElementIds("")).toEqual([]);
    expect(parseRequirementElementIds(null)).toEqual([]);
    expect(parseRequirementElementIds("not-json")).toEqual([]);
    expect(parseRequirementElementIds('{"a": 1}')).toEqual([]);
  });

  it("toggles element ids without mutating the input array", () => {
    const base = ["el-api"];
    const added = toggleElementId(base, "el-db");
    expect(added).toEqual(["el-api", "el-db"]);
    expect(base).toEqual(["el-api"]);
    expect(toggleElementId(added, "el-api")).toEqual(["el-db"]);
  });

  it("builds an edit draft and trims the PATCH payload", () => {
    const draft = requirementEditDraft(sampleRow);
    expect(draft.elementIds).toEqual(["el-api", "el-gw"]);
    expect(draft.verificationMethod).toBe("security_test");
    expect(draft.verificationProcedure).toBe("Send unauthenticated request and assert 401.");

    const body = buildRequirementPatch({
      ...draft,
      title: "  Updated title  ",
      statement: "  Updated statement  ",
      rationale: "  ",
      elementIds: ["el-gw"],
      verificationMethod: "code_review",
      verificationProcedure: "  Inspect auth middleware  ",
    });
    expect(body).toEqual({
      title: "Updated title",
      statement: "Updated statement",
      rationale: "",
      priority: "high",
      threat_id: "thr-1",
      control_implementation_id: "ctrl-1",
      element_ids: ["el-gw"],
      verification_method: "code_review",
      verification_procedure: "Inspect auth middleware",
    });
  });

  it("defaults verify draft from the requirement and evidence count", () => {
    const withEvidence = requirementVerifyDraft(sampleRow, 1);
    expect(withEvidence).toEqual({
      result: "pass",
      method: "security_test",
      procedure: "Send unauthenticated request and assert 401.",
      notes: "",
    });

    const withoutEvidence = requirementVerifyDraft(sampleRow, 0);
    expect(withoutEvidence.result).toBe("partial");
    expect(withoutEvidence.method).toBe("security_test");
    expect(withoutEvidence.procedure).toBe("Send unauthenticated request and assert 401.");

    expect(
      buildRequirementVerifyBody({
        result: "pass",
        method: "security_test",
        procedure: "  Run auth suite  ",
        notes: "  Verified in staging  ",
      }),
    ).toEqual({
      result: "pass",
      method: "security_test",
      procedure: "Run auth suite",
      notes: "Verified in staging",
    });

    expect(
      buildRequirementVerifyBody({
        result: "fail",
        method: "",
        procedure: "   ",
        notes: "",
      }),
    ).toEqual({ result: "fail" });
  });
});
