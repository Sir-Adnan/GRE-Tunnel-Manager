// The usage list: state chips with counts, a toolbar (search, kind, grouping,
// sort, reorder), then its sections with a cycle total each. Rows stand in the
// saved order of the Connections and tunnel pages, and Reorder here saves that
// same order. Grouping and totals: ./usage-groups.ts.
import { useContext, useState } from "react";
import { ArrowUpDown, Download } from "lucide-react";
import { Button } from "@/components/ui/button";
import { HelpTip } from "@/components/help";
import { ReorderList } from "@/components/ReorderList";
import { Segmented } from "@/components/Segmented";
import { EngineGlyph } from "@/components/shared";
import { ConnectionToolbar } from "@/features/connections/ConnectionToolbar";
import type { Listing } from "@/features/nodes/types";
import { useLoaded } from "@/features/operations/hooks";
import type { Inventory, Metrics } from "@/lib/api";
import { groupOf } from "@/lib/connection-groups";
import { engineName, number, trafficBytes } from "@/lib/format";
import { useListView } from "@/lib/group-view";
import { LocaleContext, useT } from "@/lib/i18n";
import { usePanelRoute } from "@/lib/use-panel-route";
import { useReorder } from "@/lib/use-reorder";
import { canAutoPause } from "./accounting";
import { QuotaStatus } from "./QuotaStatus";
import { TrafficActions } from "./TrafficActions";
import { UsageHeading } from "./UsageHeading";
import { UsageRows } from "./UsageRows";
import {
  orderableKinds,
  orderLists,
  rowsOfKind,
  usageGroupings,
  usageSections,
  type OrderedKind,
} from "./usage-groups";
import {
  inState,
  matchesQuery,
  stateCounts,
  usageSorts,
  type StateFilter,
  type UsageRow,
  type UsageSort,
} from "./usage-row";

const stateFilters = ["all", "on", "off", "removed"] as const;
const kindFilters = ["all", "forward", "gre", "reverse"] as const;
const known = <T extends string>(
  values: readonly T[],
  value: string | null,
): T => (values.includes(value as T) ? (value as T) : values[0]);

export function UsageList({
  rows,
  inventory,
  metrics,
  busy,
  run,
  refresh,
  onDetails,
  onExport,
}: {
  rows: UsageRow[];
  inventory: Inventory;
  metrics?: Metrics;
  busy: boolean;
  run: (r: unknown) => Promise<void>;
  refresh: () => Promise<void>;
  onDetails: (id: string) => void;
  /** Receives the rows the filters left, in the order shown. */
  onExport: (rows: UsageRow[]) => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { params, updateParams } = usePanelRoute();
  const [query, setQuery] = useState("");
  const state = known<StateFilter>(stateFilters, params.get("state"));
  const kind = known(kindFilters, params.get("kind"));
  const sort = known<UsageSort>(usageSorts, params.get("sort"));
  const [grouping, setGrouping] = useListView("traffic", usageGroupings);
  const [ordering, setOrdering] = useState<OrderedKind>("forward");
  const reorder = useReorder(orderLists[ordering]);
  const { value: nodes } = useLoaded<Listing>(
    grouping === "exit" ? "nodes" : "",
    () => 60,
  );

  const found = rows.filter(
    (r) =>
      matchesQuery(r, query) && (kind === "all" || groupOf(r.engine) === kind),
  );
  const counts = stateCounts(found);
  const shown = found.filter((r) => inState(r, state));
  const sections = usageSections(shown, grouping, inventory, nodes?.nodes);
  const kinds = kindFilters.filter(
    (k) => k === "all" || rows.some((r) => groupOf(r.engine) === k),
  );
  const orderable = orderableKinds(shown);

  const actions = (row: UsageRow) => (
    <TrafficActions
      compact
      id={row.id}
      name={row.name}
      removed={row.state === "removed"}
      policy={row.policy}
      revision={metrics?.revision}
      disabled={busy}
      run={run}
      refresh={refresh}
      canAutoPause={canAutoPause(metrics, row.id)}
    />
  );
  const quota = (row: UsageRow) => (
    <QuotaStatus
      counter={row.counter}
      policy={row.policy}
      blocked={metrics?.blocked?.[row.id]}
    />
  );
  if (reorder.active) {
    const list = rowsOfKind(shown, ordering);
    // The saved list holds more than this page counts, such as reverse exits.
    const everything = (
      ordering === "forward"
        ? inventory.connections
        : inventory.resources.filter(
            (r) => (r.engine === "gre") === (ordering === "gre"),
          )
    ).map((x) => x.id);
    return (
      <ReorderList
        key={ordering}
        label={t("usageReorder").replace("{kind}", t(`group_${ordering}`))}
        items={list.map((row) => ({
          id: row.id,
          label: row.name,
          meta: (
            <>
              <EngineGlyph engine={row.engine} className="size-3.5" />
              <bdi>{engineName(row.engine)}</bdi>
              <bdi dir="ltr" className="font-mono">
                {row.port}
              </bdi>
            </>
          ),
        }))}
        onSave={(next) =>
          reorder.save(
            everything,
            list.map((r) => r.id),
            next,
          )
        }
        onCancel={reorder.stop}
      />
    );
  }
  const filtered = Boolean(query) || state !== "all" || kind !== "all";
  return (
    <section className="usage-board" aria-labelledby="usage-board-title">
      <header className="usage-board-head">
        <div className="flex items-center gap-1">
          <h2 id="usage-board-title" className="text-base font-semibold">
            {t("allUsage")}
          </h2>
          <HelpTip>{t("usageListHelp")}</HelpTip>
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={() =>
            onExport(sections.flatMap((s) => [...s.head, ...s.rows]))
          }
          disabled={!shown.length}
        >
          <Download data-icon="inline-start" />
          {t("exportCSV")}
        </Button>
      </header>
      <Segmented
        label={t("status")}
        value={state}
        onChange={(v) => updateParams({ state: v === "all" ? "" : v })}
        options={stateFilters
          .filter((v) => v !== "removed" || counts.removed || state === v)
          .map((v) => ({
            value: v,
            label: t(v === "all" ? "groupAll" : `usageState_${v}`),
            count: number(counts[v], locale),
          }))}
      />
      <ConnectionToolbar
        title={t("allUsage")}
        query={query}
        onQuery={setQuery}
        placeholder={t("usageSearch")}
        filters={[
          ...(kinds.length > 2
            ? [
                {
                  id: "usage-kind",
                  label: t("groupKindLabel"),
                  named: true,
                  value: kind,
                  fallback: "all",
                  options: kinds.map((k) => ({
                    value: k,
                    label: t(k === "all" ? "groupAll" : `group_${k}`),
                  })),
                  onChange: (v: string) =>
                    updateParams({ kind: v === "all" ? "" : v }),
                },
              ]
            : []),
          {
            id: "usage-group",
            label: t("usageGroupBy"),
            named: true,
            value: grouping,
            fallback: usageGroupings[0],
            options: usageGroupings.map((v) => ({
              value: v,
              label: t(`usageGroup_${v}`),
            })),
            onChange: (v) => setGrouping(known(usageGroupings, v)),
          },
          {
            id: "usage-sort",
            label: t("usageSortBy"),
            named: true,
            value: sort,
            fallback: "custom",
            options: usageSorts.map((v) => ({
              value: v,
              label: t(`usageSort_${v}`),
            })),
            onChange: (v) => updateParams({ sort: v === "custom" ? "" : v }),
          },
        ]}
        reorder={orderable.map((k) => ({
          id: k,
          label: t("usageReorder").replace("{kind}", t(`group_${k}`)),
          icon: <ArrowUpDown />,
          onSelect: () => {
            // Reordering shows the custom order; a sort would hide each move.
            if (sort !== "custom") updateParams({ sort: "" });
            setOrdering(k);
            reorder.start();
          },
        }))}
      />
      {sections.map((s, i) => (
        <UsageHeading
          key={s.key}
          section={s}
          meta={
            [...s.head, ...s.rows].some((r) => r.counter) && (
              <span className="list-group-stat">
                {t("groupTotal")}{" "}
                <bdi dir="ltr" className="font-semibold text-foreground">
                  {trafficBytes(s.total, locale)}
                </bdi>
              </span>
            )
          }
        >
          <UsageRows
            section={s}
            sort={sort}
            onSort={(next) =>
              updateParams({ sort: next === "custom" ? "" : next })
            }
            labelled={i === 0}
            quota={quota}
            actions={actions}
            onOpen={onDetails}
          />
        </UsageHeading>
      ))}
      {!sections.length && (
        <div className="usage-none">
          <p>{t(filtered ? "usageNoMatch" : "noTrackableResources")}</p>
          {filtered && (
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setQuery("");
                updateParams({ state: "", kind: "" });
              }}
            >
              {t("usageClearFilters")}
            </Button>
          )}
        </div>
      )}
    </section>
  );
}
