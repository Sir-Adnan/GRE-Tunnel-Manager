// Framework-free list ordering (unit-tested in tests/forwarding.test.mjs and
// tests/shared-order.test.mjs).

/** The lists the server keeps an order for (control/order.go). */
export type OrderList =
  | "connections"
  | "gre"
  | "reverse"
  | "nodes"
  | "dashboard"
  | "dashboard-hidden";
export type Orders = Partial<Record<OrderList, string[]>>;

/** Sorts items by a saved order; unknown items keep their place after known ones. */
export function applyOrder<T>(
  items: readonly T[],
  ids: readonly string[] | undefined,
  key: (item: T) => string,
) {
  if (!ids?.length) return [...items];
  const rank = new Map(ids.map((id, i) => [id, i]));
  return items
    .map((item, index) => ({ item, index, r: rank.get(key(item)) }))
    .sort((a, b) => {
      if (a.r !== undefined && b.r !== undefined) return a.r - b.r;
      if (a.r !== undefined) return -1;
      if (b.r !== undefined) return 1;
      return a.index - b.index;
    })
    .map((x) => x.item);
}

/**
 * Moves `moved` (a visible subset, already reordered) back into the full
 * order: the visible items take the positions they held, in their new order.
 */
export function mergeOrder(
  full: readonly string[],
  visibleBefore: readonly string[],
  visibleAfter: readonly string[],
) {
  const slots = new Set(visibleBefore);
  const queue = [...visibleAfter];
  return full.map((id) => (slots.has(id) ? (queue.shift() ?? id) : id));
}

type Entry = { id: string };
type Lists<C extends Entry, R extends Entry & { engine: string }> = {
  connections: C[];
  resources: R[];
};

/**
 * The inventory in the saved order. Every page reads this one, so connections
 * and tunnels stand in the same order wherever they are listed.
 */
export function orderInventory<
  C extends Entry,
  R extends Entry & { engine: string },
  T extends Lists<C, R>,
>(inventory: T & Lists<C, R>, orders: Orders): T {
  const { connections, gre, reverse } = orders;
  if (!connections?.length && !gre?.length && !reverse?.length)
    return inventory;
  const id = (item: Entry) => item.id;
  const isGRE = (r: R) => r.engine === "gre";
  return {
    ...inventory,
    connections: applyOrder(inventory.connections, connections, id),
    resources: [
      ...applyOrder(inventory.resources.filter(isGRE), gre, id),
      ...applyOrder(
        inventory.resources.filter((r) => !isGRE(r)),
        reverse,
        id,
      ),
    ],
  };
}

/** Every connection and tunnel id, in the order of the (ordered) inventory. */
export const inventoryIds = (inventory: {
  connections: readonly Entry[];
  resources: readonly Entry[];
}) => [...inventory.connections, ...inventory.resources].map((x) => x.id);
