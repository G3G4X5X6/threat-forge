import { describe, expect, it, vi } from "vitest";
import { downloadBlob, downloadText, evidenceText, nextTransition, prettyStatus, reviewNeedsReason, reviewReasonValid, riskOverrideValid, assetElementIds, candidateSeverityValid, riskStatusValid, publishBlocked } from "./copy";

describe("downloadText", () => {
  it("creates an object URL and triggers a download click", () => {
    const click = vi.fn();
    const revoke = vi.fn();
    const create = vi.fn(() => "blob:test");
    vi.stubGlobal("URL", { createObjectURL: create, revokeObjectURL: revoke });
    const originalCreate = document.createElement.bind(document);
    vi.spyOn(document, "createElement").mockImplementation((tag: string) => {
      const el = originalCreate(tag);
      if (tag === "a") {
        Object.defineProperty(el, "click", { value: click });
      }
      return el;
    });
    downloadText("model.yaml", "schema_version: \"1.0\"\n", "application/yaml");
    expect(create).toHaveBeenCalled();
    expect(click).toHaveBeenCalled();
    expect(revoke).toHaveBeenCalledWith("blob:test");
    vi.restoreAllMocks();
  });

  it("downloads a blob with the given filename", () => {
    const click = vi.fn();
    const revoke = vi.fn();
    const create = vi.fn(() => "blob:diagram");
    vi.stubGlobal("URL", { createObjectURL: create, revokeObjectURL: revoke });
    const originalCreate = document.createElement.bind(document);
    vi.spyOn(document, "createElement").mockImplementation((tag: string) => {
      const el = originalCreate(tag);
      if (tag === "a") {
        Object.defineProperty(el, "click", { value: click });
      }
      return el;
    });
    const blob = new Blob(["<svg/>"], { type: "image/svg+xml" });
    downloadBlob("checkout-api.svg", blob);
    expect(create).toHaveBeenCalledWith(blob);
    expect(click).toHaveBeenCalled();
    expect(revoke).toHaveBeenCalledWith("blob:diagram");
    vi.restoreAllMocks();
  });
});

describe("workspace copy helpers", () => {
  it("pretty-prints status tokens", () => {
    expect(prettyStatus("in_review")).toBe("in review");
  });

  it("reads linked architecture element ids from asset properties", () => {
    expect(assetElementIds({ properties_json: "{\"element_ids\":[\"api\",\"db\"]}" })).toEqual([
      "api",
      "db",
    ]);
    expect(assetElementIds({ properties_json: "{}" })).toEqual([]);
  });

  it("reads evidence text when JSON is well formed", () => {
    expect(evidenceText('{"text":"Unencrypted flow across a trust boundary"}')).toBe(
      "Unencrypted flow across a trust boundary",
    );
  });

  it("returns the raw string when evidence is not JSON", () => {
    expect(evidenceText("not-json")).toBe("not-json");
  });

  it("advances the model lifecycle in order", () => {
    expect(nextTransition("draft")).toEqual({ next: "in_review", label: "Send to review" });
    expect(nextTransition("published")?.next).toBe("archived");
    expect(nextTransition("unknown")).toBeNull();
  });

  it("blocks publish only when validation errors are known", () => {
    expect(publishBlocked("in_review", [{ level: "error", code: "DANGLING_FLOW" }])).toBeNull();
    expect(publishBlocked("published", undefined)).toBeNull();
    expect(publishBlocked("published", [{ level: "warning", code: "SELF_FLOW" }])).toBeNull();
    expect(publishBlocked("published", [{ level: "error", code: "UNKNOWN_DATA" }])).toBe(
      "Validation errors block publish: UNKNOWN_DATA",
    );
  });

  it("requires a human reason for reject and suppress only", () => {
    expect(reviewNeedsReason("accept")).toBe(false);
    expect(reviewNeedsReason("reject")).toBe(true);
    expect(reviewNeedsReason("suppress")).toBe(true);
    expect(reviewReasonValid("reject", "")).toBe(false);
    expect(reviewReasonValid("reject", "  ")).toBe(false);
    expect(reviewReasonValid("suppress", "tracked in Jira SEC-12")).toBe(true);
    expect(reviewReasonValid("accept", "")).toBe(true);
  });

  it("accepts only catalog severities for candidate edits", () => {
    expect(candidateSeverityValid("critical")).toBe(true);
    expect(candidateSeverityValid("medium")).toBe(true);
    expect(candidateSeverityValid("apocalyptic")).toBe(false);
    expect(candidateSeverityValid("")).toBe(false);
  });

  it("requires a scored override with an explicit reason", () => {
    expect(riskOverrideValid(2, 2, "WAF compensating control")).toBe(true);
    expect(riskOverrideValid(0, 2, "WAF compensating control")).toBe(false);
    expect(riskOverrideValid(2, 6, "WAF compensating control")).toBe(false);
    expect(riskOverrideValid(2, 2, "  ")).toBe(false);
  });

  it("accepts documented risk lifecycle statuses", () => {
    expect(riskStatusValid("treatment_planned")).toBe(true);
    expect(riskStatusValid("false_positive")).toBe(true);
    expect(riskStatusValid("wishful")).toBe(false);
  });
});
