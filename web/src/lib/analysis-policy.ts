export type AnalysisPolicy = {
  on_save: boolean;
  on_publish: boolean;
  schedule_hours: number | null;
};

export const SCHEDULE_OPTIONS: Array<{ hours: number | null; label: string }> = [
  { hours: null, label: "Off" },
  { hours: 24, label: "Every 24 hours" },
  { hours: 168, label: "Every 168 hours" },
];

export function defaultAnalysisPolicy(): AnalysisPolicy {
  return { on_save: false, on_publish: false, schedule_hours: null };
}

export function parseAnalysisPolicy(raw: unknown): AnalysisPolicy {
  let value: unknown = raw;
  if (typeof raw === "string") {
    try {
      value = JSON.parse(raw);
    } catch {
      return defaultAnalysisPolicy();
    }
  }
  if (!value || typeof value !== "object") return defaultAnalysisPolicy();
  const rec = value as Record<string, unknown>;
  const hours = rec.schedule_hours;
  return {
    on_save: rec.on_save === true,
    on_publish: rec.on_publish === true,
    schedule_hours: typeof hours === "number" && hours >= 1 && hours <= 168 ? hours : null,
  };
}

export function scheduleSelectValue(hours: number | null): string {
  return hours == null ? "" : String(hours);
}

export function parseScheduleSelect(value: string): number | null {
  if (!value) return null;
  const hours = Number(value);
  return Number.isInteger(hours) && hours >= 1 && hours <= 168 ? hours : null;
}

export function scheduleOptions(current: number | null): Array<{ hours: number | null; label: string }> {
  if (current == null || SCHEDULE_OPTIONS.some((option) => option.hours === current)) {
    return SCHEDULE_OPTIONS;
  }
  return [...SCHEDULE_OPTIONS, { hours: current, label: `Every ${current} hours` }];
}
