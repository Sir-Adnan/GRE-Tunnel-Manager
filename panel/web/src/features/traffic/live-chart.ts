// The live speed chart as numbers: how much time the width covers, round
// speed steps and the points of a line. Framework-free; unit-tested in
// tests/live-chart.test.mjs.
import { mostSamples } from "../../lib/sparkline.ts";

/**
 * Samples the width holds. It starts short, so the chart is full from the
 * first seconds, then grows to the whole window. The oldest sample waits past
 * the left edge, so the line never leaves a gap there while it drifts.
 */
export const liveWindow = (count: number) =>
  Math.min(mostSamples, Math.max(4, count)) - 1;

/** Round speed steps in bits (1, 2 or 5 × 10^n) as bytes per second; the last one is the top of the chart. */
export function rateTicks(max: number, count = 3): number[] {
  const bits = Math.max(max * 8, 1000);
  const raw = bits / count;
  const power = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 5, 10].find((n) => n * power >= raw)! * power;
  const steps = Math.max(1, Math.ceil(bits / step));
  return Array.from({ length: steps }, (_, i) => ((i + 1) * step) / 8);
}

/** Where a sample sits from the left, 0–100, in a window that ends at the right edge. */
export const sampleX = (index: number, count: number) =>
  100 - (100 * (count - 1 - index)) / (liveWindow(count) - 1);

/** The sample nearest to a position, 0–1 from the left. */
export function sampleAt(position: number, count: number) {
  const fromEnd = Math.round((1 - position) * (liveWindow(count) - 1));
  return Math.min(count - 1, Math.max(0, count - 1 - fromEnd));
}

export const average = (values: readonly number[]) =>
  values.reduce((sum, v) => sum + v, 0) / Math.max(1, values.length);

export const peak = (values: readonly number[]) => Math.max(0, ...values);

/** A live trend as the list's shares need it: who moves what part of the total. */
export const share = (value: number, total: number) =>
  total > 0 ? Math.min(100, (100 * value) / total) : 0;
