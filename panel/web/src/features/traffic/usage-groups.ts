// The sections of the usage list: by kind, by state, by customer, by the server
// traffic leaves for, by the GRE tunnel it rides on, or all in one.
// Framework-free; unit-tested in tests/usage-groups.test.mjs.
import type { Inventory, Resource } from "../../lib/api.ts";
import {
  groupItems,
  groupOf,
  type ConnectionGroup,
} from "../../lib/connection-groups.ts";
import { exitGroups, type ExitGroup } from "../../lib/exit-groups.ts";
import { routeGroups } from "../../lib/route-groups.ts";
import type { Node } from "../nodes/types.ts";
import {
  cycleTotal,
  rowsTotal,
  usageStates,
  type UsageRow,
  type UsageState,
} from "./usage-row.ts";

export const usageGroupings = [
  "kind",
  "state",
  "customer",
  "exit",
  "route",
  "none",
] as const;
export type UsageGrouping = (typeof usageGroupings)[number];

export type UsageSection = {
  key: string;
  /** What the heading says. */
  title:
    | { by: "kind"; kind: ConnectionGroup }
    | { by: "state"; state: UsageState }
    /** No label means connections without a customer. */
    | { by: "customer"; label: string }
    | { by: "exit"; exit: Pick<ExitGroup, "kind" | "address" | "name"> }
    /** No tunnel means everything that does not use one. */
    | { by: "route"; tunnel?: Resource }
    | { by: "none" };
  /** Tunnels that stay above the rows that ride on them. */
  head: UsageRow[];
  rows: UsageRow[];
  total: number;
};

const section = (
  key: string,
  title: UsageSection["title"],
  rows: UsageRow[],
  head: UsageRow[] = [],
): UsageSection => ({
  key,
  title,
  head,
  rows,
  total:
    title.by === "route" && title.tunnel
      ? // A tunnel's own bytes already include those of its forwards.
        head.reduce((sum, r) => sum + cycleTotal(r), 0)
      : rowsTotal([...head, ...rows]),
});

const byKind = (rows: readonly UsageRow[]) =>
  groupItems(rows, (r) => (r.state === "removed" ? undefined : r.engine)).map(
    ({ group, items }) => section(group, { by: "kind", kind: group }, items),
  );

export function usageSections(
  rows: readonly UsageRow[],
  grouping: UsageGrouping,
  inventory: Inventory,
  nodes: readonly Node[] = [],
): UsageSection[] {
  const present = rows.filter((r) => r.state !== "removed"),
    removed = rows.filter((r) => r.state === "removed");
  switch (grouping) {
    case "kind":
      return byKind(rows);
    case "state":
      return usageStates.flatMap((state) => {
        const items = rows.filter((r) => r.state === state);
        return items.length
          ? [section(state, { by: "state", state }, items)]
          : [];
      });
    case "customer": {
      const groups = new Map<string, UsageRow[]>();
      for (const row of rows) {
        const label = row.policy?.label?.trim() ?? "";
        groups.set(label, [...(groups.get(label) ?? []), row]);
      }
      // Customers stand in the order of their first connection.
      return [...groups]
        .sort(([a], [b]) => Number(!a) - Number(!b))
        .map(([label, items]) =>
          section(`customer:${label}`, { by: "customer", label }, items),
        );
    }
    case "exit":
      return [...byExit(present, inventory, nodes), ...byKind(removed)];
    case "route":
      return [
        ...routeGroups(
          present,
          (r) => r.id,
          inventory.resources,
          inventory.connections,
        ).map(({ tunnel, head, items }) =>
          section(
            tunnel?.id ?? "direct",
            { by: "route", tunnel },
            items,
            head ? [head] : [],
          ),
        ),
        ...byKind(removed),
      ];
    case "none":
      return rows.length ? [section("all", { by: "none" }, [...rows])] : [];
  }
}

/** A forward stands under its exit server, with the GRE tunnels to that server above it. */
function byExit(
  rows: readonly UsageRow[],
  inventory: Inventory,
  nodes: readonly Node[],
): UsageSection[] {
  const byID = new Map(rows.map((r) => [r.id, r]));
  const connections = new Map(inventory.connections.map((c) => [c.id, c]));
  const tunnels = inventory.resources.filter(
    (r) => r.engine === "gre" && r.remote && byID.has(r.id),
  );
  const groups = exitGroups(
    rows.flatMap((r) => connections.get(r.id) ?? []),
    inventory.resources,
    inventory.host.addresses ?? [],
    nodes,
  );
  // A tunnel without forwards still leads to its server.
  for (const { remote } of tunnels)
    if (!groups.some((g) => g.address === remote))
      groups.push({
        key: remote!,
        kind: "server",
        address: remote,
        tunnels: [],
        items: [],
      });
  const used = new Set(tunnels.map((r) => r.id));
  const sections = groups.map(({ key, kind, address, name, items }) => {
    for (const item of items) used.add(item.id);
    return section(
      `exit:${key}`,
      { by: "exit", exit: { kind, address, name } },
      items.map((c) => byID.get(c.id)!),
      address
        ? tunnels
            .filter((r) => r.remote === address)
            .map((r) => byID.get(r.id)!)
        : [],
    );
  });
  // Reverse tunnels publish a port from the far side: they have no exit here.
  return [...sections, ...byKind(rows.filter((r) => !used.has(r.id)))];
}

/** The saved lists some rows belong to, when there is something to reorder in them. */
export const orderLists = {
  forward: "connections",
  gre: "gre",
  reverse: "reverse",
} as const;
export type OrderedKind = keyof typeof orderLists;

export function orderableKinds(rows: readonly UsageRow[]): OrderedKind[] {
  return (Object.keys(orderLists) as OrderedKind[]).filter(
    (kind) => rowsOfKind(rows, kind).length > 1,
  );
}
export const rowsOfKind = (rows: readonly UsageRow[], kind: ConnectionGroup) =>
  rows.filter((r) => r.state !== "removed" && groupOf(r.engine) === kind);
