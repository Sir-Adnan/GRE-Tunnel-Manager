// The hours of the day a path is slowest, from its last week. Framework-free;
// unit-tested in tests/health-quality.test.mjs.
import type { LatencyPoint } from "./latency.ts";

export type DailyHour = {
  hour: number;
  mean: number | null;
  loss: number | null;
  busy: boolean;
};

export type DailyPattern = {
  hours: DailyHour[];
  /** The longest run of busy hours, around midnight too; none when calm. */
  from?: number;
  /** The hour the run ends at (exclusive), 0–23. */
  to?: number;
  /** How much the ping rises in those hours, in ms. */
  extra?: number;
  /** Packet loss in those hours, in percent. */
  loss?: number;
};

/** Hours needed before a pattern means anything. */
const enough = 12;

/**
 * An hour is busy when its ping is well above the day's calm level (its lower
 * quartile) or it loses packets that other hours do not.
 */
export function dailyPattern(
  points: readonly LatencyPoint[] | undefined,
): DailyPattern | undefined {
  const measured = (points ?? []).filter((p) => p.mean_ms != null);
  if (!points || points.length !== 24 || measured.length < enough)
    return undefined;
  const quartile = (values: number[]) =>
    values.sort((a, b) => a - b)[Math.floor(values.length / 4)];
  const calm = quartile(measured.map((p) => p.mean_ms!));
  const calmLoss = quartile(measured.map((p) => p.loss ?? 0));
  const hours = points.map((p, hour) => ({
    hour,
    mean: p.mean_ms,
    loss: p.loss,
    busy:
      p.mean_ms != null &&
      (p.mean_ms > calm + Math.max(10, calm * 0.2) ||
        (p.loss ?? 0) > calmLoss + 1),
  }));
  if (hours.every((h) => h.busy) || !hours.some((h) => h.busy))
    return { hours };
  let best = { from: 0, length: 0 };
  for (let from = 0; from < 24; from++) {
    if (!hours[from].busy || hours[(from + 23) % 24].busy) continue;
    let length = 0;
    while (hours[(from + length) % 24].busy) length++;
    if (length > best.length) best = { from, length };
  }
  const run = Array.from(
    { length: best.length },
    (_, i) => hours[(best.from + i) % 24],
  );
  const average = (values: number[]) =>
    values.reduce((a, b) => a + b, 0) / values.length;
  return {
    hours,
    from: best.from,
    to: (best.from + best.length) % 24,
    extra: Math.max(0, Math.round(average(run.map((h) => h.mean!)) - calm)),
    loss: Math.round(average(run.map((h) => h.loss ?? 0)) * 10) / 10,
  };
}
