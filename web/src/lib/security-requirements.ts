import type {
  PatchSecurityRequirementBody,
  SecurityRequirementRow,
  VerifySecurityRequirementBody,
} from "../api";

export const REQUIREMENT_PRIORITIES = ["low", "medium", "high", "critical"] as const;

export const REQUIREMENT_VERIFICATION_METHODS = [
  "code_review",
  "unit_test",
  "security_test",
  "sast",
  "dast",
  "pen_test",
  "manual",
] as const;

export const REQUIREMENT_VERIFICATION_RESULTS = ["pass", "partial", "fail"] as const;

export type RequirementEditDraft = {
  title: string;
  statement: string;
  rationale: string;
  priority: string;
  threatId: string;
  controlImplementationId: string;
  elementIds: string[];
  verificationMethod: string;
  verificationProcedure: string;
};

export type RequirementVerifyDraft = {
  result: string;
  method: string;
  procedure: string;
  notes: string;
};

/** Parse `element_ids_json` safely into deduplicated, non-empty architecture element IDs. */
export function parseRequirementElementIds(raw: string | null | undefined): string[] {
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const unique: string[] = [];
    for (const item of parsed) {
      if (typeof item !== "string") continue;
      const trimmed = item.trim();
      if (trimmed && !unique.includes(trimmed)) unique.push(trimmed);
    }
    return unique;
  } catch {
    return [];
  }
}

/** Toggle one architecture element ID inside a requirement's linked element selection. */
export function toggleElementId(current: string[], id: string): string[] {
  const trimmed = id.trim();
  if (!trimmed) return current;
  return current.includes(trimmed)
    ? current.filter((item) => item !== trimmed)
    : [...current, trimmed];
}

export function requirementEditDraft(row: SecurityRequirementRow): RequirementEditDraft {
  return {
    title: row.title,
    statement: row.statement,
    rationale: row.rationale ?? "",
    priority: row.priority || "medium",
    threatId: row.threat_id ?? "",
    controlImplementationId: row.control_implementation_id ?? "",
    elementIds: parseRequirementElementIds(row.element_ids_json),
    verificationMethod: row.verification_method ?? "",
    verificationProcedure: row.verification_procedure ?? "",
  };
}

export function buildRequirementPatch(draft: RequirementEditDraft): PatchSecurityRequirementBody {
  return {
    title: draft.title.trim(),
    statement: draft.statement.trim(),
    rationale: draft.rationale.trim(),
    priority: draft.priority,
    threat_id: draft.threatId.trim(),
    control_implementation_id: draft.controlImplementationId.trim(),
    element_ids: draft.elementIds,
    verification_method: draft.verificationMethod.trim(),
    verification_procedure: draft.verificationProcedure.trim(),
  };
}

export function requirementVerifyDraft(
  row: SecurityRequirementRow,
  evidenceCount: number,
): RequirementVerifyDraft {
  return {
    result: evidenceCount > 0 ? "pass" : "partial",
    method: row.verification_method ?? "",
    procedure: row.verification_procedure ?? "",
    notes: "",
  };
}

export function buildRequirementVerifyBody(
  draft: RequirementVerifyDraft,
): VerifySecurityRequirementBody {
  const method = draft.method.trim();
  const procedure = draft.procedure.trim();
  const notes = draft.notes.trim();
  return {
    result: draft.result,
    ...(method ? { method } : {}),
    ...(procedure ? { procedure } : {}),
    ...(notes ? { notes } : {}),
  };
}
