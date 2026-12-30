import { describe, expect, it } from "vitest";
import {
  expiredAcceptanceDate,
  latestTreatmentId,
  treatmentReviewDateSuffix,
} from "./acceptance-expiry";

describe("treatment history review dates", () => {
  const today = "2026-12-30";

  it("picks the latest treatment by created_at and then id", () => {
    expect(
      latestTreatmentId([
        { id: "b", created_at: "2026-01-01T00:00:00.000Z" },
        { id: "c", created_at: "2026-01-02T00:00:00.000Z" },
        { id: "a", created_at: "2026-01-02T00:00:00.000Z" },
      ]),
    ).toBe("c");
    expect(latestTreatmentId([])).toBeNull();
  });

  it("marks a passed review date on the latest treatment of an accepted risk as expired", () => {
    expect(treatmentReviewDateSuffix("2020-01-01", true, "accepted", today)).toBe(
      " · expired 2020-01-01",
    );
    expect(treatmentReviewDateSuffix(" 2020-01-01 ", true, "accepted", today)).toBe(
      " · expired 2020-01-01",
    );
  });

  it("keeps today or later, and a risk that is no longer accepted, as expires", () => {
    expect(treatmentReviewDateSuffix("2026-12-30", true, "accepted", today)).toBe(
      " · expires 2026-12-30",
    );
    expect(treatmentReviewDateSuffix("2026-12-30T00:00:00Z", true, "accepted", today)).toBe(
      " · expires 2026-12-30T00:00:00Z",
    );
    expect(treatmentReviewDateSuffix("2099-01-01", true, "accepted", today)).toBe(
      " · expires 2099-01-01",
    );
    expect(treatmentReviewDateSuffix("2020-01-01", true, "mitigated", today)).toBe(
      " · expires 2020-01-01",
    );
  });

  it("keeps an older treatment row as the review date it recorded", () => {
    expect(treatmentReviewDateSuffix("2020-01-01", false, "accepted", today)).toBe(
      " · expires 2020-01-01",
    );
  });

  it("shows nothing when the treatment has no review date", () => {
    expect(treatmentReviewDateSuffix(null, true, "accepted", today)).toBe("");
    expect(treatmentReviewDateSuffix("", true, "accepted", today)).toBe("");
    expect(treatmentReviewDateSuffix("   ", true, "accepted", today)).toBe("");
  });

  it("compares the review date with today as text", () => {
    expect(expiredAcceptanceDate("accepted", "2026-12-29T23:00:00Z", today)).toBe(
      "2026-12-29T23:00:00Z",
    );
    expect(expiredAcceptanceDate("accepted", "2026-12-30", today)).toBeNull();
  });
});
