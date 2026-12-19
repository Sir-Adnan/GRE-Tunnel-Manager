import type { HostPressure } from "../../operations/types";
import type { ServerRow } from "./server-model";

export const measures = ["flows", "cpu", "memory", "loss"] as const;
export type Measure = (typeof measures)[number];

export function comparison(
  rows: ServerRow[],
  measure: Measure,
  now: number,
  host?: HostPressure,
) {
  return rows
    .filter((r) => r.node.status !== "revoked")
    .map(({ node, load }) => {
      const seen = node.local
        ? (host?.time ?? node.last_seen)
        : node.probes?.seen;
      const age = now - Date.parse(seen ?? "");
      const stale =
        node.status !== "online" ||
        !Number.isFinite(age) ||
        age > 180000 ||
        age < -30000;
      const links = node.probes?.report.tunnels ?? [];
      const losses = links.flatMap((link) =>
        // Successful bursts omit zero loss in the Go report. A jitter
        // sample proves this was a burst even on a zero-loss path.
        link.ok && (link.loss_percent != null || link.jitter_ms != null)
          ? [link.loss_percent ?? 0]
          : [],
      );
      const values: Partial<Record<Measure, number>> = stale
        ? {}
        : node.local
          ? {
              cpu: host?.cpu_percent,
              memory: host?.memory_percent ?? load.memory,
              flows: host?.conntrack_percent,
            }
          : {
              cpu: load.cpu,
              memory: load.memory,
              flows: load.flows,
              loss: losses.length ? Math.max(...losses) : undefined,
            };
      return {
        node,
        seen,
        stale,
        values,
        down: stale ? 0 : links.filter((link) => !link.ok).length,
      };
    })
    .sort((a, b) => (b.values[measure] ?? -1) - (a.values[measure] ?? -1));
}
