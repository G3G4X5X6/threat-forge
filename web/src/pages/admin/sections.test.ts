import { describe, expect, it } from "vitest";
import { ADMIN_SECTIONS, DEFAULT_ADMIN_SECTION } from "./sections";

describe("administration sections", () => {
  it("keeps the section strip in the documented order", () => {
    expect(ADMIN_SECTIONS.map((section) => section.id)).toEqual([
      "organization",
      "users",
      "teams",
      "access",
      "catalogs",
      "libraries",
      "risk-models",
      "rules",
      "reports",
      "attack",
      "integrations",
      "retention",
      "audit",
    ]);
  });

  it("gives every section a routable id, a label, and one orientation sentence", () => {
    const seen = new Set<string>();
    for (const section of ADMIN_SECTIONS) {
      expect(section.id, `${section.id} is not a URL segment`).toMatch(/^[a-z][a-z0-9-]*$/);
      expect(seen.has(section.id), `${section.id} is listed twice`).toBe(false);
      seen.add(section.id);
      expect(section.label.trim().length, `${section.id} has no label`).toBeGreaterThan(0);
      // The blurb replaced a page-wide kicker: it must orient, not explain the panel.
      const sentences = section.blurb.trim().split(/(?<=\.)\s+/);
      expect(sentences.length, `${section.id} blurb is not a single sentence`).toBe(1);
    }
  });

  it("sends /admin to the first section", () => {
    expect(DEFAULT_ADMIN_SECTION).toBe("organization");
    expect(ADMIN_SECTIONS[0].id).toBe(DEFAULT_ADMIN_SECTION);
  });
});
