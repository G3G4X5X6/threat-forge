import { describe, expect, it } from "vitest";
import {
  parseAnalysisPolicy,
  parseScheduleSelect,
  scheduleOptions,
  scheduleSelectValue,
} from "./analysis-policy";

describe("parseAnalysisPolicy", () => {
  it("defaults missing or invalid payloads", () => {
    expect(parseAnalysisPolicy(undefined)).toEqual({
      on_save: false,
      on_publish: false,
      schedule_hours: null,
    });
    expect(parseAnalysisPolicy("{")).toEqual({
      on_save: false,
      on_publish: false,
      schedule_hours: null,
    });
  });

  it("reads objects and JSON strings", () => {
    expect(parseAnalysisPolicy({ on_save: true, on_publish: false, schedule_hours: 24 })).toEqual({
      on_save: true,
      on_publish: false,
      schedule_hours: 24,
    });
    expect(
      parseAnalysisPolicy('{"on_save":false,"on_publish":true,"schedule_hours":null}'),
    ).toEqual({
      on_save: false,
      on_publish: true,
      schedule_hours: null,
    });
  });
});

describe("schedule select", () => {
  it("round-trips off and hour values", () => {
    expect(scheduleSelectValue(null)).toBe("");
    expect(parseScheduleSelect("")).toBeNull();
    expect(parseScheduleSelect("24")).toBe(24);
    expect(parseScheduleSelect("0")).toBeNull();
  });

  it("keeps a custom current interval in the option list", () => {
    const labels = scheduleOptions(12).map((option) => option.label);
    expect(labels).toContain("Every 12 hours");
    expect(scheduleOptions(24).map((option) => option.hours)).toEqual([null, 24, 168]);
  });
});
