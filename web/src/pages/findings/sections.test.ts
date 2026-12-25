import { describe, expect, it } from "vitest";
import { DEFAULT_FINDING_SECTION, FINDING_SECTIONS } from "./sections";

describe("findings center sections", () => {
  it("keeps the queue strip in the documented order", () => {
    expect(FINDING_SECTIONS.map((section) => section.id)).toEqual([
      "candidates",
      "controls",
      "risks",
      "findings",
      "remediation",
    ]);
  });

  it("gives every queue a routable id, a label, and one orientation sentence", () => {
    const seen = new Set<string>();
    for (const section of FINDING_SECTIONS) {
      expect(section.id, `${section.id} is not a URL segment`).toMatch(/^[a-z][a-z0-9-]*$/);
      expect(seen.has(section.id), `${section.id} is listed twice`).toBe(false);
      seen.add(section.id);
      expect(section.label.trim().length, `${section.id} has no label`).toBeGreaterThan(0);
      // The blurb is the queue's own orientation sentence, so it must stay one sentence.
      const sentences = section.blurb.trim().split(/(?<=\.)\s+/);
      expect(sentences.length, `${section.id} blurb is not a single sentence`).toBe(1);
    }
  });

  it("sends /findings to the first queue", () => {
    expect(DEFAULT_FINDING_SECTION).toBe("candidates");
    expect(FINDING_SECTIONS[0].id).toBe(DEFAULT_FINDING_SECTION);
  });
});
