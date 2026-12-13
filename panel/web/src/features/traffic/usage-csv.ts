import type { Metrics } from "@/lib/api";
import { cycleUsage, downloadCSV } from "./accounting";
import type { UsageRow } from "./usage-row";

/** The current cycle of these rows, in their order. */
export function exportUsage(rows: readonly UsageRow[], metrics?: Metrics) {
  downloadCSV("tunnel-traffic.csv", [
    [
      "ID",
      "Name",
      "State",
      "Engine",
      "Port",
      "Customer",
      "Received bytes (cycle)",
      "Sent bytes (cycle)",
      "Quota bytes",
      "Quota direction",
      "Automatic pause",
      "Traffic blocked",
      "Cycle start",
      "Last sample",
    ],
    ...rows.map((r) => {
      const v = r.counter ? cycleUsage(r.counter) : { received: "", sent: "" };
      return [
        r.id,
        r.name,
        r.state,
        r.engine,
        r.port,
        r.policy?.label || "",
        v.received,
        v.sent,
        r.policy?.limit || 0,
        r.policy?.direction || "total",
        r.policy?.stop_on_limit ? "yes" : "no",
        metrics?.blocked?.[r.id] ? "yes" : "no",
        r.counter?.cycle_start || metrics?.since || "",
        r.counter?.updated || "",
      ];
    }),
  ]);
}
