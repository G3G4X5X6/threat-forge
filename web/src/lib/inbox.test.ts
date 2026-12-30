import { describe, expect, it } from "vitest";
import { candidateReviewHref, controlWorkspaceHref, findingWorkspaceHref, inboxWorkHint, remediationWorkspaceHref, riskWorkspaceHref, selectedQueryValue } from "./inbox";

describe("candidateReviewHref", () => {
  it("deep-links to the model Review tab with the candidate selected", () => {
    expect(candidateReviewHref("model-1", "cand-9")).toBe(
      "/models/model-1?tab=candidates&selected=cand-9",
    );
    expect(controlWorkspaceHref("model-1", "ctrl-9")).toBe(
      "/models/model-1?tab=controls&selected=ctrl-9",
    );
    expect(remediationWorkspaceHref("model-1", "task-9")).toBe(
      "/models/model-1?tab=remediation&selected=task-9",
    );
    expect(findingWorkspaceHref("model-1", "find-9")).toBe(
      "/models/model-1?tab=findings&selected=find-9",
    );
    expect(riskWorkspaceHref("model-1", "risk-9")).toBe(
      "/models/model-1?tab=risks&selected=risk-9",
    );
  });
});

describe("selectedQueryValue", () => {
  it("returns a trimmed id and ignores empty values", () => {
    expect(selectedQueryValue("cand-9")).toBe("cand-9");
    expect(selectedQueryValue("  cand-9  ")).toBe("cand-9");
    expect(selectedQueryValue("")).toBeNull();
    expect(selectedQueryValue("   ")).toBeNull();
    expect(selectedQueryValue(null)).toBeNull();
    expect(selectedQueryValue(undefined)).toBeNull();
  });
});

describe("inboxWorkHint", () => {
  it("links candidate, finding, control, risk, and remediation counts", () => {
    expect(inboxWorkHint({ open_candidates: 2, open_findings: 1, open_controls: 1, open_risks: 1, open_remediation: 1 })).toEqual({
      kind: "candidates",
      href: "/findings/candidates",
      text: "2 candidates still need a human decision.",
    });
    expect(inboxWorkHint({ open_candidates: 0, open_findings: 3, open_controls: 1, open_risks: 1, open_remediation: 1 })).toEqual({
      kind: "findings",
      href: "/findings/findings",
      text: "3 findings are still unfinished.",
    });
    expect(inboxWorkHint({ open_candidates: 0, open_findings: 0, open_controls: 2, open_risks: 4, open_remediation: 1 })).toEqual({
      kind: "controls",
      href: "/findings/controls",
      text: "2 controls still need verification.",
    });
    expect(inboxWorkHint({ open_candidates: 0, open_findings: 0, open_controls: 0, open_risks: 4, open_remediation: 1 })).toEqual({
      kind: "risks",
      href: "/findings/risks",
      text: "4 risks still need closure.",
    });
    expect(inboxWorkHint({ open_candidates: 0, open_findings: 0, open_controls: 0, open_risks: 0, open_remediation: 5 })).toEqual({
      kind: "remediation",
      href: "/findings/remediation",
      text: "5 remediation tasks are still unfinished.",
    });
    expect(inboxWorkHint({ open_candidates: 0, open_findings: 0, open_controls: 0, open_risks: 0, open_remediation: 0 })).toBeNull();
    expect(inboxWorkHint(undefined)).toBeNull();
  });
});
