// The Status tab: a state filter with counts and a search, then one
// section per kind (forwards, GRE tunnels, reverse tunnels) with problems
// first inside each, or, in route view, one section per GRE tunnel with the
// forwards that ride on it. Filtering and grouping are view-only.
import { useContext, useState } from "react";
import { Search } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Segmented } from "@/components/Segmented";
import { ListGroup } from "@/components/ListGroup";
import { RouteSection } from "@/components/RouteSection";
import { GroupViewSwitch } from "@/components/GroupView";
import { useGroupView } from "@/lib/group-view";
import { routeGroups } from "@/lib/route-groups";
import type { Inventory } from "@/lib/api";
import { number } from "@/lib/format";
import { groupItems, groupOf } from "@/lib/connection-groups";
import { LocaleContext, useT } from "@/lib/i18n";
import type { HealthOwner } from "@/features/operations/types";
import { OwnerList } from "./OwnerList";
import type { HealthSpan } from "./timeline";
import {
  filterOwners,
  healthCounts,
  healthFilters,
  isProblem,
  type HealthFilter,
} from "./filter";

const labels: Record<HealthFilter, string> = {
  all: "healthFilterAll",
  problems: "healthFilterProblems",
  up: "healthFilterUp",
};

export function StatusList({
  owners,
  inventory,
  ...rest
}: { owners: HealthOwner[]; inventory: Inventory } & Omit<
  Parameters<typeof OwnerList>[0],
  "owners" | "span"
>) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const counts = healthCounts(owners);
  const [filter, setFilter] = useState<HealthFilter>("all");
  const [query, setQuery] = useState("");
  const [span, setSpan] = useState<HealthSpan>("24h");
  const shown = filterOwners(owners, filter, query);
  const sections = groupItems(shown, (o) => o.engine);
  const [view, setView] = useGroupView("health");
  const hasGRE = inventory.resources.some((r) => r.engine === "gre");
  const routes =
    view === "route" && hasGRE
      ? routeGroups(
          shown,
          (o) => o.owner,
          inventory.resources,
          inventory.connections,
        )
      : undefined;
  const summary = (list: HealthOwner[]) => {
    const up = list.filter((o) => o.status === "up").length;
    const problems = list.filter(isProblem).length;
    return (
      <>
        <span className="list-group-stat">
          {t("groupSummaryUp")
            .replace("{up}", number(up, locale))
            .replace("{n}", number(list.length, locale))}
        </span>
        {problems > 0 && (
          <span className="list-group-alert">
            {t("groupProblems").replace("{n}", number(problems, locale))}
          </span>
        )}
      </>
    );
  };
  return (
    <div className="flex flex-col gap-4">
      <div className="health-toolbar">
        <Segmented
          label={t("healthFilterLabel")}
          value={filter}
          onChange={(value) => setFilter(value as HealthFilter)}
          options={healthFilters.map((value) => ({
            value,
            label: t(labels[value]),
            count: number(counts[value], locale),
          }))}
        />
        <Segmented
          label={t("healthSpan")}
          value={span}
          onChange={(value) => setSpan(value as HealthSpan)}
          options={[
            { value: "24h", label: t("healthWindow24h") },
            { value: "30d", label: t("healthWindow30d") },
          ]}
        />
        {hasGRE && <GroupViewSwitch value={view} onChange={setView} />}
        {owners.length > 5 && (
          <div className="connection-search health-search">
            <Search className="pointer-events-none absolute start-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              aria-label={t("search")}
              placeholder={t("search")}
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              className="ps-9"
            />
          </div>
        )}
      </div>
      {routes ? (
        routes.length ? (
          routes.map(({ tunnel, head, items }) => (
            <RouteSection
              key={tunnel?.id ?? "direct"}
              tunnel={tunnel}
              riders={items.length}
              meta={summary(head ? [head, ...items] : items)}
            >
              <OwnerList
                owners={head ? [head, ...items] : items}
                span={span}
                {...rest}
              />
            </RouteSection>
          ))
        ) : (
          <p className="rounded-lg border border-dashed p-6 text-center text-sm text-muted-foreground">
            {t("healthFilterEmpty")}
          </p>
        )
      ) : sections.length ? (
        sections.map(({ group, items }) => {
          const all = owners.filter((o) => groupOf(o.engine) === group);
          const up = all.filter((o) => o.status === "up").length;
          const problems = all.filter(isProblem).length;
          return (
            <ListGroup
              key={group}
              group={group}
              count={items.length}
              meta={
                <>
                  <span className="list-group-stat">
                    {t("groupSummaryUp")
                      .replace("{up}", number(up, locale))
                      .replace("{n}", number(all.length, locale))}
                  </span>
                  {problems > 0 && (
                    <span className="list-group-alert">
                      {t("groupProblems").replace(
                        "{n}",
                        number(problems, locale),
                      )}
                    </span>
                  )}
                </>
              }
            >
              <OwnerList owners={items} span={span} {...rest} />
            </ListGroup>
          );
        })
      ) : (
        <p className="rounded-lg border border-dashed p-6 text-center text-sm text-muted-foreground">
          {t("healthFilterEmpty")}
        </p>
      )}
    </div>
  );
}
