// One line of the usage list. Framework-free; unit-tested in
// tests/usage-groups.test.mjs.
import type { Metrics, TrafficPolicy } from "../../lib/api.ts";
import { cycleUsage, quotaUsage } from "./accounting.ts";
import type { TrafficResource } from "./resources.ts";

/** On, switched off, or removed: usage is kept after the connection is gone. */
export const usageStates = ["on", "off", "removed"] as const;
export type UsageState = (typeof usageStates)[number];

export type UsageRow = {
  id: string;
  name: string;
  /** "archived" when a removed item was never counted under a known engine. */
  engine: string;
  port: string;
  state: UsageState;
  counter?: Metrics["counters"][string];
  policy?: TrafficPolicy;
};

/** Everything that can be counted, in list order, then what was removed (last seen first). */
export function usageRows(
  resources: readonly TrafficResource[],
  metrics?: Pick<Metrics, "counters" | "policies" | "known">,
): UsageRow[] {
  const facts = (id: string) => ({
    counter: metrics?.counters[id],
    policy: metrics?.policies?.[id],
  });
  const present = new Set(resources.map((r) => r.id));
  const removed = [
    ...new Set([
      ...Object.keys(metrics?.counters ?? {}),
      ...Object.keys(metrics?.policies ?? {}),
    ]),
  ].filter((id) => !present.has(id));
  return [
    ...resources.map(({ id, name, engine, port, on }): UsageRow => ({
      id,
      name: name || id,
      engine,
      port,
      state: on ? "on" : "off",
      ...facts(id),
    })),
    ...removed
      .map((id): UsageRow => {
        const known = metrics?.known?.[id];
        return {
          id,
          name: known?.name || id,
          engine: known?.engine || "archived",
          port: known?.port || "",
          state: "removed",
          ...facts(id),
        };
      })
      .sort((a, b) => seen(b) - seen(a) || a.id.localeCompare(b.id)),
  ];
}
const seen = (row: UsageRow) => Date.parse(row.counter?.updated ?? "") || 0;

export function cycleTotal(row: UsageRow) {
  if (!row.counter) return 0;
  const v = cycleUsage(row.counter);
  return v.received + v.sent;
}

/**
 * What some rows moved together. The forwards over a GRE tunnel carry the same
 * bytes as the tunnel, so tunnels count only when nothing else is there.
 */
export function rowsTotal(rows: readonly UsageRow[]) {
  const own = rows.filter((r) => r.engine !== "gre");
  return (own.length ? own : rows).reduce((sum, r) => sum + cycleTotal(r), 0);
}

export const usageSorts = ["custom", "name", "usage", "quota"] as const;
export type UsageSort = (typeof usageSorts)[number];

const compare: Record<
  Exclude<UsageSort, "custom">,
  (a: UsageRow, b: UsageRow) => number
> = {
  name: (a, b) => a.name.localeCompare(b.name, "en", { numeric: true }),
  usage: (a, b) => cycleTotal(b) - cycleTotal(a),
  quota: (a, b) =>
    quotaUsage(b.counter, b.policy).percent -
    quotaUsage(a.counter, a.policy).percent,
};

/** Sorted rows; ties, and "custom", keep the order of the lists. */
export const sortRows = (rows: readonly UsageRow[], sort: UsageSort) =>
  sort === "custom" ? [...rows] : [...rows].sort(compare[sort]);

export type StateFilter = "all" | UsageState;

/** Rows per state filter. "All" is what exists now: removed items have their own. */
export function stateCounts(
  rows: readonly UsageRow[],
): Record<StateFilter, number> {
  const count = (state: UsageState) =>
    rows.filter((r) => r.state === state).length;
  const on = count("on"),
    off = count("off");
  return { all: on + off, on, off, removed: count("removed") };
}

export const inState = (row: UsageRow, filter: StateFilter) =>
  filter === "all" ? row.state !== "removed" : row.state === filter;

/** Name, port, customer or id. */
export function matchesQuery(row: UsageRow, query: string) {
  return `${row.name} ${row.port} ${row.policy?.label ?? ""} ${row.id}`
    .toLocaleLowerCase()
    .includes(query.trim().toLocaleLowerCase());
}
