// The limits of the server's own load, with the same bounds as the server
// (panel/internal/health/load.go). Framework-free; unit-tested in
// tests/dashboard-layout.test.mjs.
import type { LoadLimits } from "../operations/types.ts";

export const loadLimitKeys = ["cpu", "memory", "disk", "minutes"] as const;

/** A limit is off (0) or 50–99 percent; the time is 2–60 minutes. */
export const loadLimitValid = (key: keyof LoadLimits, value: number) =>
  Number.isInteger(value) &&
  (key === "minutes"
    ? value >= 2 && value <= 60
    : value === 0 || (value >= 50 && value <= 99));

export const loadLimitsValid = (limits: LoadLimits) =>
  loadLimitKeys.every((key) => loadLimitValid(key, limits[key]));
