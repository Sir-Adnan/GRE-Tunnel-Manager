import type { Metrics, TrafficPolicy } from "../../lib/api.ts";
export function cycleUsage(c: Metrics["counters"][string]) {
  return {
    received: Math.max(0, c.received - (c.baseline_received || 0)),
    sent: Math.max(0, c.sent - (c.baseline_sent || 0)),
  };
}
export function quotaUsage(
  c: Metrics["counters"][string] | undefined,
  p: TrafficPolicy | undefined,
) {
  const v = c ? cycleUsage(c) : { received: 0, sent: 0 };
  const used =
    p?.direction === "received"
      ? v.received
      : p?.direction === "sent"
        ? v.sent
        : v.received + v.sent;
  return {
    used,
    percent: p?.limit ? Math.min(100, (100 * used) / p.limit) : 0,
    reached: Boolean(p?.limit && used >= p.limit),
  };
}
/** Pausing at the quota needs the item's counter. */
export const canAutoPause = (metrics: Metrics | undefined, id: string) =>
  Boolean(
    metrics?.settings.enabled &&
    (!metrics.settings.ids.length || metrics.settings.ids.includes(id)),
  );
export type QuotaTone = "ok" | "warn" | "problem";
/** Warning from 80% on, or when the pace fills the quota within three days. */
export function quotaTone(
  quota: { percent: number; reached: boolean },
  fullAt?: string,
  now = Date.now(),
): QuotaTone {
  if (quota.reached) return "problem";
  const soon =
    fullAt !== undefined && Date.parse(fullAt) - now < 3 * 86_400_000;
  return quota.percent >= 80 || soon ? "warn" : "ok";
}
export function csvCell(v: string | number) {
  const text = String(v);
  return `"${(/^[\s]*[=+@-]/.test(text) ? "'" : "") + text.replaceAll('"', '""')}"`;
}

export function downloadCSV(name: string, rows: (string | number)[][]) {
  const data = rows.map((row) => row.map(csvCell).join(",")).join("\r\n");
  const url = URL.createObjectURL(
    new Blob(["\uFEFF", data], { type: "text/csv;charset=utf-8" }),
  );
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}
