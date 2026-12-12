// SVG path for a small trend line. Framework-free; unit-tested in tests/sparkline.test.mjs.

/** Points across a trend's width unless the caller says otherwise. */
export const sparkSamples = 30;

/** The most a live trend keeps: a minute at the fastest pace, one second. */
export const mostSamples = 60;

/**
 * Readings in the last minute at a pace in seconds, so "last minute" is true
 * at every pace. A slow pace keeps a few more, or there would be no line.
 */
export const minuteSamples = (seconds: number) =>
  seconds > 0
    ? Math.min(mostSamples, Math.max(8, Math.round(60 / seconds)))
    : mostSamples;

/** Adds a reading and keeps the newest `keep`; a missing reading breaks nothing, it is skipped. */
export function pushSample(
  history: readonly number[],
  value?: number | null,
  keep = sparkSamples,
) {
  if (value == null || !Number.isFinite(value)) return history;
  return [...history.slice(-(keep - 1)), value];
}

/**
 * Maps values onto a width × height box, oldest on the left. A fixed `max` (100 for percentages) keeps the
 * scale honest; otherwise the largest value reaches five sixths of it. Returns "" until there are two points.
 * `samples` is how many readings fill the width: a live trend grows into it, a finished one passes its length.
 */
export function sparkPath(
  values: readonly number[],
  width: number,
  height: number,
  max?: number,
  samples = sparkSamples,
) {
  if (values.length < 2) return "";
  const top = Math.max(max ?? Math.max(...values) * 1.2, Number.EPSILON);
  const step = width / (samples - 1);
  const start = width - step * (values.length - 1);
  const pad = 1;
  return values
    .map((v, i) => {
      const x = start + step * i;
      const y =
        pad + (height - 2 * pad) * (1 - Math.min(Math.max(v, 0), top) / top);
      return `${i ? "L" : "M"}${x.toFixed(1)} ${y.toFixed(1)}`;
    })
    .join(" ");
}

/** The area under a sparkPath line, closed along the bottom edge; "" until there are two points. */
export function sparkArea(line: string, height: number) {
  const points = [...line.matchAll(/[ML](-?[\d.]+) (-?[\d.]+)/g)];
  if (points.length < 2) return "";
  const first = points[0][1];
  const last = points[points.length - 1][1];
  return `${line} L${last} ${height} L${first} ${height} Z`;
}
