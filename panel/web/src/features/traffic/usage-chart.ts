// The usage chart as data: which connections get a color, what each column
// holds, how the period compares with the one before. Framework-free;
// unit-tested in tests/usage-chart.test.mjs.
import type { UsageView } from "../../lib/api.ts";

export const usageRanges = ["hour", "day", "week", "month"] as const;
export type UsageRange = (typeof usageRanges)[number];

/** Colored series; everything after them is one gray "Other". */
export const maxSeries = 6;
export const otherID = "other";

export type UsageSeries = {
  id: string;
  /** 1–6 for a color of its own, 0 for Other; a direction in a chart of one connection. */
  slot: number | "received" | "sent";
  received: number;
  sent: number;
  total: number;
  /** Share of the whole period, 0–1. */
  share: number;
};

export type UsageColumn = {
  /** Seconds since the epoch. */
  time: number;
  received: number;
  sent: number;
  total: number;
  /** One value per series, in the order of the series list. */
  parts: number[];
};

export type UsageChartModel = {
  series: UsageSeries[];
  columns: UsageColumn[];
  received: number;
  sent: number;
  total: number;
  previous: number;
  /** Change against the period before, as a fraction; absent when it cannot be compared. */
  change?: number;
  max: number;
  ticks: number[];
};

const sum = (rows: readonly (readonly [number, number])[]) =>
  rows.reduce<[number, number]>((t, v) => [t[0] + v[0], t[1] + v[1]], [0, 0]);

/** Every counted id with what it moved in the period, busiest first. */
export function usageTotals(
  view: UsageView,
  uncounted: ReadonlySet<string>,
): { id: string; received: number; sent: number; total: number }[] {
  return Object.entries(view.series)
    .filter(([id]) => !uncounted.has(id))
    .map(([id, rows]) => {
      const [received, sent] = sum(rows);
      return { id, received, sent, total: received + sent };
    })
    .filter((row) => row.total > 0)
    .sort((a, b) => b.total - a.total || a.id.localeCompare(b.id));
}

/**
 * Color slots stay with a connection: one that already has a color keeps it
 * when the period or the ranking changes, and only a newcomer takes a slot
 * that is free or belongs to a connection no longer shown.
 */
export function seriesSlots(
  current: Readonly<Record<string, number>>,
  shown: readonly string[],
): Record<string, number> {
  const next: Record<string, number> = {};
  const wanted = shown.slice(0, maxSeries);
  for (const id of wanted) if (current[id]) next[id] = current[id];
  const used = new Set(Object.values(next));
  let slot = 1;
  for (const id of wanted) {
    if (next[id]) continue;
    while (used.has(slot)) slot++;
    next[id] = slot;
    used.add(slot);
  }
  return next;
}

/** Round byte steps (1, 2 or 5 × 10^n of the unit) so the axis reads GiB, not fractions. */
export function byteTicks(max: number, count = 3): number[] {
  if (!(max > 0)) return [];
  const unit = 1024 ** Math.min(4, Math.floor(Math.log(max) / Math.log(1024)));
  const raw = max / unit / count;
  const power = 10 ** Math.floor(Math.log10(raw));
  const step =
    ([1, 2, 5, 10].find((n) => n * power >= raw) ?? 10) * power * unit;
  const ticks = [];
  for (let v = step; v < max + step; v += step) ticks.push(v);
  return ticks;
}

export function usageChart(
  view: UsageView,
  uncounted: ReadonlySet<string>,
  slots: Readonly<Record<string, number>>,
  /** Show one connection only. */
  focus?: string,
): UsageChartModel {
  const all = usageTotals(view, uncounted);
  const whole = all.reduce((t, r) => t + r.total, 0) || 1;
  const series: UsageSeries[] = all
    .filter((r) => slots[r.id])
    .sort((a, b) => slots[a.id] - slots[b.id])
    .map((r) => ({ ...r, slot: slots[r.id], share: r.total / whole }));
  const rest = all.filter((r) => !slots[r.id]);
  if (rest.length)
    series.push(
      rest.reduce<UsageSeries>(
        (t, r) => ({
          ...t,
          received: t.received + r.received,
          sent: t.sent + r.sent,
          total: t.total + r.total,
          share: t.share + r.total / whole,
        }),
        { id: otherID, slot: 0, received: 0, sent: 0, total: 0, share: 0 },
      ),
    );
  const members = (id: string) =>
    id === otherID ? rest.map((r) => r.id) : [id];
  const focused = series.some((s) => s.id === focus) ? focus : undefined;
  const columns = view.times.map((time, i) => {
    let received = 0,
      sent = 0;
    const parts = series.map((s) => {
      if (focused && s.id !== focused) return 0;
      let total = 0;
      for (const id of members(s.id)) {
        const [r, t] = view.series[id]?.[i] ?? [0, 0];
        received += r;
        sent += t;
        total += r + t;
      }
      return total;
    });
    return { time, received, sent, total: received + sent, parts };
  });
  const [received, sent] = sum(columns.map((c) => [c.received, c.sent]));
  const total = received + sent;
  const previous = Object.entries(view.previous)
    .filter(([id]) =>
      focused ? members(focused).includes(id) : !uncounted.has(id),
    )
    .reduce((t, [, v]) => t + v[0] + v[1], 0);
  const top = Math.max(0, ...columns.map((c) => c.total));
  const ticks = byteTicks(top);
  return {
    series,
    columns,
    received,
    sent,
    total,
    previous,
    change: view.comparable && previous > 0 ? total / previous - 1 : undefined,
    max: ticks.at(-1) ?? 1,
    ticks,
  };
}

/** One connection's period, its two directions as the two series. */
export function usageDirections(view: UsageView, id: string): UsageChartModel {
  const columns = view.times.map((time, i) => {
    const [received, sent] = view.series[id]?.[i] ?? [0, 0];
    return {
      time,
      received,
      sent,
      total: received + sent,
      parts: [received, sent],
    };
  });
  const [received, sent] = sum(columns.map((c) => [c.received, c.sent]));
  const total = received + sent;
  const [down, up] = view.previous[id] ?? [0, 0];
  const previous = down + up;
  const ticks = byteTicks(Math.max(0, ...columns.map((c) => c.total)));
  const line = (key: "received" | "sent", value: number): UsageSeries => ({
    id: key,
    slot: key,
    received: key === "received" ? value : 0,
    sent: key === "sent" ? value : 0,
    total: value,
    share: total ? value / total : 0,
  });
  return {
    series: [line("received", received), line("sent", sent)],
    columns,
    received,
    sent,
    total,
    previous,
    change: view.comparable && previous > 0 ? total / previous - 1 : undefined,
    max: ticks.at(-1) ?? 1,
    ticks,
  };
}

/** Whole days until a moment, never less than one hour as a fraction of a day. */
export function daysUntil(iso: string, now = Date.now()) {
  return Math.max(1 / 24, (Date.parse(iso) - now) / 86_400_000);
}

export const gib = 1024 ** 3;

/** What a number of bytes costs at a price per GiB. */
export const usageCost = (bytes: number, price: number) =>
  (bytes / gib) * price;
