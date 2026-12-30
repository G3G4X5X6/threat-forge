import { describe, expect, it } from "vitest";
import { releaseGateBadge } from "./gate-policy";

const passing = { allowed: true, blockers: [] };
const blocked = (n: number) => ({
  allowed: false,
  blockers: Array.from({ length: n }, (_, i) => ({ code: "open_high_risk", subject_id: `r${i}` })),
});

describe("release readiness badge", () => {
  it("shows nothing for an archived model, whatever the gate says", () => {
    expect(releaseGateBadge("archived", passing).visible).toBe(false);
    expect(releaseGateBadge("archived", blocked(2)).visible).toBe(false);
    expect(releaseGateBadge("archived", blocked(2)).tone).toBe("none");
  });

  it("shows nothing until the gate has answered", () => {
    expect(releaseGateBadge("draft", undefined).visible).toBe(false);
    expect(releaseGateBadge("approved", null).visible).toBe(false);
  });

  it("shows nothing for a lifecycle state it does not know", () => {
    expect(releaseGateBadge("retired", blocked(1)).visible).toBe(false);
  });

  it("keeps the release decision wording once the model is approved", () => {
    const one = releaseGateBadge("approved", blocked(1));
    expect(one).toMatchObject({ visible: true, tone: "danger", label: "1 release blocker", blocked: true });
    expect(one.className).toBe("chip chip-high");
    expect(releaseGateBadge("approved", blocked(3)).label).toBe("3 release blockers");
    const ready = releaseGateBadge("approved", passing);
    expect(ready).toMatchObject({ visible: true, tone: "success", label: "Release ready", blocked: false });
    expect(ready.className).toBe("chip chip-ok");
  });

  it("calls out a published model that no longer meets the release gate", () => {
    const drift = releaseGateBadge("published", blocked(1));
    expect(drift).toMatchObject({
      visible: true,
      tone: "warning",
      label: "Published · 1 gate blocker",
      summary: "Published, but no longer meets the release gate",
      blocked: true,
    });
    expect(drift.className).toBe("chip chip-warning");
    expect(releaseGateBadge("published", blocked(2)).label).toBe("Published · 2 gate blockers");
    const still = releaseGateBadge("published", passing);
    expect(still).toMatchObject({ visible: true, tone: "subtle", label: "Release gate: passing", blocked: false });
  });

  it("reads the gate as advice, not an error, while drafting or reviewing", () => {
    for (const status of ["draft", "in_review"]) {
      const one = releaseGateBadge(status, blocked(1));
      expect(one).toMatchObject({ visible: true, tone: "advisory", label: "1 item would block publish", blocked: true });
      expect(one.className).not.toContain("chip-high");
      expect(one.className).not.toContain("danger");
      expect(releaseGateBadge(status, blocked(4)).label).toBe("4 items would block publish");
      const ready = releaseGateBadge(status, passing);
      expect(ready).toMatchObject({ visible: true, tone: "subtle", label: "Ready for publish gate", blocked: false });
    }
  });

  it("reads the status case-insensitively", () => {
    expect(releaseGateBadge("Approved", passing).label).toBe("Release ready");
    expect(releaseGateBadge("ARCHIVED", passing).visible).toBe(false);
  });
});
