import type { Metrics, TrafficPolicy } from "@/lib/api";
import { cycleUsage } from "./accounting";

/** One line of the usage list; a removed item has no resource but keeps its counter. */
export type UsageRow = {
  id: string;
  resource?: { name: string; engine: string; port: string };
  counter?: Metrics["counters"][string];
  policy?: TrafficPolicy;
};

export const rowName = (row: UsageRow) => row.resource?.name || row.id;

export function cycleTotal(row: UsageRow) {
  if (!row.counter) return 0;
  const v = cycleUsage(row.counter);
  return v.received + v.sent;
}
