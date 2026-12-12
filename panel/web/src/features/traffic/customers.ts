// Usage per customer: the connections that share a customer label, added up.
// GRE interfaces are left out, because the forwards over them already carry
// the same bytes. Framework-free; unit-tested in tests/usage-chart.test.mjs.
import type { Metrics, UsageView } from "../../lib/api.ts";
import { cycleUsage, quotaUsage } from "./accounting.ts";
import type { TrafficResource } from "./resources.ts";

export type Customer = {
  /** The label; empty for connections without one. */
  label: string;
  items: {
    id: string;
    name: string;
    port: string;
    range: number;
    cycle: number;
    percent?: number;
  }[];
  range: number;
  received: number;
  sent: number;
  cycle: number;
  /** The fullest quota among its connections, in percent. */
  percent?: number;
};

export function customers(
  resources: readonly TrafficResource[],
  metrics: Pick<Metrics, "counters" | "policies">,
  view: UsageView | undefined,
): Customer[] {
  const groups = new Map<string, Customer>();
  for (const r of resources) {
    const counter = metrics.counters[r.id];
    if (!counter || r.engine === "gre") continue;
    const policy = metrics.policies?.[r.id];
    const label = policy?.label?.trim() ?? "";
    const group = groups.get(label) ?? {
      label,
      items: [],
      range: 0,
      received: 0,
      sent: 0,
      cycle: 0,
    };
    let received = 0,
      sent = 0;
    for (const [down, up] of view?.series[r.id] ?? []) {
      received += down;
      sent += up;
    }
    const cycle = cycleUsage(counter);
    const percent = policy?.limit
      ? quotaUsage(counter, policy).percent
      : undefined;
    group.items.push({
      id: r.id,
      name: r.name || r.id,
      port: r.port,
      range: received + sent,
      cycle: cycle.received + cycle.sent,
      percent,
    });
    group.received += received;
    group.sent += sent;
    group.range += received + sent;
    group.cycle += cycle.received + cycle.sent;
    if (percent !== undefined)
      group.percent = Math.max(group.percent ?? 0, percent);
    groups.set(label, group);
  }
  for (const group of groups.values())
    group.items.sort((a, b) => b.range - a.range || b.cycle - a.cycle);
  // Labelled customers first, by usage; the unlabelled rest closes the list.
  return [...groups.values()].sort(
    (a, b) =>
      Number(!a.label) - Number(!b.label) ||
      b.range - a.range ||
      a.label.localeCompare(b.label),
  );
}
