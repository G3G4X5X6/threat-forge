import { describe, expect, it } from "vitest";
import {
  suppressionExpiryLine,
  suppressionExpirySuffix,
  suppressionHasExpired,
} from "./suppression-expiry";

describe("candidate suppression expiry", () => {
  const now = new Date("2026-12-30T12:00:00.000Z");

  it("keeps a YYYY-MM-DD expiry active through that UTC day", () => {
    expect(suppressionHasExpired("2026-12-30", now)).toBe(false);
    expect(suppressionHasExpired("2026-12-31", now)).toBe(false);
    expect(suppressionHasExpired("2026-12-29", now)).toBe(true);
  });

  it("expires an RFC3339 timestamp once it is at or before now", () => {
    expect(suppressionHasExpired("2026-12-30T12:00:00.000Z", now)).toBe(true);
    expect(suppressionHasExpired("2026-12-30T12:00:00.001Z", now)).toBe(false);
    expect(suppressionHasExpired("2026-12-30T11:59:59Z", now)).toBe(true);
    expect(suppressionHasExpired("2026-12-30T20:00:00+08:00", now)).toBe(true);
    expect(suppressionHasExpired("2026-12-30T20:00:00.001+08:00", now)).toBe(false);
    expect(suppressionHasExpired("2026-12-30T06:00:00-05:00", now)).toBe(true);
    expect(suppressionHasExpired("2026-12-30T07:00:00.001-05:00", now)).toBe(false);
    expect(suppressionHasExpired("2026-12-30t12:00:00z", now)).toBe(true);
  });

  it("never expires a blank or missing expiry", () => {
    expect(suppressionHasExpired(null, now)).toBe(false);
    expect(suppressionHasExpired(undefined, now)).toBe(false);
    expect(suppressionHasExpired("   ", now)).toBe(false);
  });

  it("compares a value that is not RFC3339 with now as text", () => {
    expect(suppressionHasExpired("2020-01-01 00:00:00", now)).toBe(true);
    expect(suppressionHasExpired("2027-01-01 00:00:00", now)).toBe(false);
    expect(suppressionHasExpired("2026-02-30T00:00:00Z", now)).toBe(true);
  });

  it("says an expired earlier suppression no longer holds", () => {
    expect(suppressionExpirySuffix("2026-12-29", now)).toBe(
      " · expired 2026-12-29 (earlier suppression no longer holds)",
    );
    expect(suppressionExpirySuffix("2026-12-30", now)).toBe(" · expires 2026-12-30");
    expect(suppressionExpirySuffix(null, now)).toBe("");
    expect(suppressionExpiryLine("2026-12-30T11:00:00Z", now)).toBe(
      "Suppression expired 2026-12-30T11:00:00Z (earlier suppression no longer holds)",
    );
    expect(suppressionExpiryLine("2027-01-01", now)).toBe("Suppression expires 2027-01-01");
    expect(suppressionExpiryLine(null, now)).toBe("");
  });
});
