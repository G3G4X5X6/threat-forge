import { describe, expect, it } from "vitest";
import { evidenceText, nextTransition, prettyStatus } from "./copy";

describe("workspace copy helpers", () => {
  it("pretty-prints status tokens", () => {
    expect(prettyStatus("in_review")).toBe("in review");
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
});
