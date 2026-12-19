// Health list filter. The list keeps the order people gave their connections;
// the problem cards above it are the place where the worst comes first.
import { textFilter } from "../../lib/search-text.ts";
import type { HealthOwner, HealthStatus } from "../operations/types.ts";

export const healthFilters = ["all", "problems", "up"] as const;
export type HealthFilter = (typeof healthFilters)[number];

const rank: Record<HealthStatus, number> = {
  down: 0,
  degraded: 1,
  unknown: 2,
  up: 3,
};

export function isProblem(owner: Pick<HealthOwner, "status">): boolean {
  return owner.status === "down" || owner.status === "degraded";
}

export function healthCounts(owners: readonly HealthOwner[]) {
  const problems = owners.filter(isProblem).length;
  return {
    all: owners.length,
    problems,
    up: owners.filter((o) => o.status === "up").length,
  } satisfies Record<HealthFilter, number>;
}

/** Worst state first; equal states keep their order. */
export const worstFirst = (owners: readonly HealthOwner[]): HealthOwner[] =>
  [...owners].sort((a, b) => rank[a.status] - rank[b.status]);

/** Rows for a filter and search text, in the order they came. */
export function filterOwners(
  owners: readonly HealthOwner[],
  filter: HealthFilter,
  query = "",
): HealthOwner[] {
  const matches = textFilter(query);
  return owners
    .filter((o) =>
      filter === "problems"
        ? isProblem(o)
        : filter === "up"
          ? o.status === "up"
          : true,
    )
    .filter(
      (o) =>
        !query ||
        matches(
          [
            o.name,
            o.owner,
            ...o.targets.flatMap((x) => [x.address, x.unit, x.port]),
          ].join(" "),
        ),
    );
}
