// The route view of a list (Health, Traffic): each GRE tunnel with the
// forwards that ride on it, then everything that does not use a tunnel. A
// forward rides on a tunnel when it leaves through the tunnel's interface or
// sends to an address inside the tunnel (the same rule that warns before a
// tunnel is turned off: features/gre/model.ts `dependents`).
//
// A forward that matches two tunnels (destinations in both) is listed under
// each, because it uses both paths; the "direct" section never repeats one.

import type { Connection, Resource } from "./api";
import { dependents } from "../features/gre/model.ts";

export type RouteGroup<T> = {
  /** The tunnel, or undefined for the section of direct items. */
  tunnel?: Resource;
  /** The tunnel's own item (its health row or usage), when the list has it. */
  head?: T;
  /** Forwards on this tunnel, or direct items, in list order. */
  items: T[];
};

/**
 * Splits list items by route. idOf gives the item's connection or resource id;
 * items of unknown ids (removed connections) count as direct.
 */
export function routeGroups<T>(
  items: readonly T[],
  idOf: (item: T) => string,
  resources: readonly Resource[],
  connections: Connection[],
): RouteGroup<T>[] {
  const byID = new Map(items.map((item) => [idOf(item), item]));
  const used = new Set<string>();
  const groups: RouteGroup<T>[] = [];
  for (const tunnel of resources) {
    if (tunnel.engine !== "gre") continue;
    const riders = dependents(tunnel, connections).map((c) => c.id);
    const head = byID.get(tunnel.id);
    const members = items.filter((item) => riders.includes(idOf(item)));
    if (!head && !members.length) continue;
    if (head) used.add(tunnel.id);
    for (const id of riders) used.add(id);
    groups.push({ tunnel, head, items: members });
  }
  const direct = items.filter((item) => !used.has(idOf(item)));
  if (direct.length) groups.push({ items: direct });
  return groups;
}
