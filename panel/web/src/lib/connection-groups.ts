// Connection kinds for lists that mix forwards, GRE tunnels and reverse
// tunnels (Health, Traffic). Forwards carry user traffic; a GRE tunnel is the
// path some forwards ride on; a reverse tunnel publishes a port from the far
// side. Lists show one section per kind, in this order, so the kinds are never
// interleaved. "archived" is usage kept for something that no longer exists.

export const connectionGroups = [
  "forward",
  "gre",
  "reverse",
  "archived",
] as const;
export type ConnectionGroup = (typeof connectionGroups)[number];

/** Reverse engines; mirrors model.ReverseEngines in the Go panel. */
export const REVERSE_ENGINES = ["frp", "rathole", "backhaul", "gost"] as const;
export function isReverseEngine(engine?: string): boolean {
  return (REVERSE_ENGINES as readonly string[]).includes(engine ?? "");
}

/** The section an engine belongs to; no engine means removed (archived). */
export function groupOf(engine?: string): ConnectionGroup {
  if (!engine || engine === "archived") return "archived";
  if (engine === "gre") return "gre";
  if (isReverseEngine(engine)) return "reverse";
  return "forward";
}

export type Grouped<T> = { group: ConnectionGroup; items: T[] };

/**
 * Splits items into sections in the fixed kind order, keeping each item's
 * order inside its section and leaving out empty sections.
 */
export function groupItems<T>(
  items: readonly T[],
  engineOf: (item: T) => string | undefined,
): Grouped<T>[] {
  const buckets = new Map<ConnectionGroup, T[]>();
  for (const item of items) {
    const group = groupOf(engineOf(item));
    const list = buckets.get(group);
    if (list) list.push(item);
    else buckets.set(group, [item]);
  }
  return connectionGroups
    .filter((group) => buckets.has(group))
    .map((group) => ({ group, items: buckets.get(group)! }));
}

/** How many items fall into each section (all four keys, zero when empty). */
export function groupCounts<T>(
  items: readonly T[],
  engineOf: (item: T) => string | undefined,
): Record<ConnectionGroup, number> {
  const counts: Record<ConnectionGroup, number> = {
    forward: 0,
    gre: 0,
    reverse: 0,
    archived: 0,
  };
  for (const item of items) counts[groupOf(engineOf(item))] += 1;
  return counts;
}
