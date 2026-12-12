// The usage list: a toolbar (search, kind filter, CSV), then one section per
// kind (forwards, GRE tunnels, reverse tunnels) with its own cycle total.
// Removed items stay behind a toggle at the end. GRE interfaces carry the
// bytes of the forwards over them, so their section never adds to a total.
// Route view instead shows each GRE tunnel (its own bytes) above the forwards
// that ride on it, then the direct items.
import { useContext, useState } from "react";
import { ArrowDown, Download, Search } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableHeader,
  TableHead,
  TableBody,
  TableRow,
  TableCell,
} from "@/components/ui/table";
import { Segmented } from "@/components/Segmented";
import { ListGroup } from "@/components/ListGroup";
import { RouteSection } from "@/components/RouteSection";
import { GroupViewSwitch } from "@/components/GroupView";
import { useGroupView } from "@/lib/group-view";
import { routeGroups } from "@/lib/route-groups";
import { groupIcons } from "@/components/group-icons";
import { HelpTip } from "@/components/help";
import type { Inventory, Metrics } from "@/lib/api";
import {
  connectionGroups,
  groupCounts,
  groupItems,
  type ConnectionGroup,
} from "@/lib/connection-groups";
import { LocaleContext, useT } from "@/lib/i18n";
import { number, trafficBytes } from "@/lib/format";
import { quotaUsage } from "./accounting";
import { UsageCycle, UsageIdentity } from "./UsageCells";
import { cycleTotal, rowName, type UsageRow } from "./usage-row";
import { QuotaStatus } from "./QuotaStatus";
import { LiveRateBadge } from "./live";
import { TrafficActions } from "./TrafficActions";

export type UsageKind = "all" | Exclude<ConnectionGroup, "archived">;

/** Rows shown per section before "Show all". */
const sectionSize = 20;

const engineOf = (row: UsageRow) => row.resource?.engine;

type SortKey = "name" | "usage" | "quota";

const order: Record<SortKey, (a: UsageRow, b: UsageRow) => number> = {
  name: (a, b) => rowName(a).localeCompare(rowName(b), "en", { numeric: true }),
  usage: (a, b) => cycleTotal(b) - cycleTotal(a),
  quota: (a, b) =>
    quotaUsage(b.counter, b.policy).percent -
    quotaUsage(a.counter, a.policy).percent,
};

export function UsageList(p: {
  /** Rows after the search; the kind filter is applied here. */
  rows: UsageRow[];
  inventory: Inventory;
  metrics?: Metrics;
  busy: boolean;
  run: (r: unknown) => Promise<void>;
  refresh: () => Promise<void>;
  query: string;
  onQuery: (v: string) => void;
  kind: UsageKind;
  onKind: (v: UsageKind) => void;
  onDetails: (id: string) => void;
  onExport: () => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [view, setView] = useGroupView("traffic");
  const hasGRE = p.inventory.resources.some((r) => r.engine === "gre");
  const routes =
    view === "route" && hasGRE
      ? routeGroups(
          p.rows.filter((row) => row.resource),
          (row) => row.id,
          p.inventory.resources,
          p.inventory.connections,
        )
      : undefined;
  const [sort, setSort] = useState<SortKey>("usage");
  const sortHead = (key: SortKey, label: string) => (
    <TableHead
      aria-sort={
        sort === key ? (key === "name" ? "ascending" : "descending") : undefined
      }
    >
      <button
        type="button"
        className="usage-sort"
        data-active={sort === key || undefined}
        onClick={() => setSort(key)}
      >
        {label}
        <ArrowDown aria-hidden />
      </button>
    </TableHead>
  );
  const [showRemoved, setShowRemoved] = useState(false);
  const counts = groupCounts(p.rows, engineOf);
  const kinds = connectionGroups.filter(
    (g): g is Exclude<ConnectionGroup, "archived"> =>
      g !== "archived" && counts[g] > 0,
  );
  const sections = groupItems(p.rows, engineOf).filter(
    ({ group }) =>
      (group === "archived" && p.kind === "all" && showRemoved) ||
      (group !== "archived" && (p.kind === "all" || p.kind === group)),
  );
  // Each row's share of the busiest row in its section, as a quiet bar.
  const largest = (rows: UsageRow[]) =>
    Math.max(1, ...rows.map((r) => cycleTotal(r)));
  const actions = (row: UsageRow) => (
    <TrafficActions
      compact
      id={row.id}
      name={rowName(row)}
      removed={!row.resource}
      connection={p.inventory.connections.find((c) => c.id === row.id)}
      policy={row.policy}
      revision={p.metrics?.revision}
      disabled={p.busy}
      run={p.run}
      refresh={p.refresh}
      canAutoPause={Boolean(
        p.metrics?.settings.enabled &&
        (!p.metrics.settings.ids.length ||
          p.metrics.settings.ids.includes(row.id)),
      )}
    />
  );
  const identity = (row: UsageRow) => (
    <UsageIdentity row={row} onOpen={() => p.onDetails(row.id)} />
  );
  const quota = (row: UsageRow) => (
    <QuotaStatus
      counter={row.counter}
      policy={row.policy}
      blocked={p.metrics?.blocked?.[row.id]}
    />
  );
  const totalStat = (total: number) => (
    <span className="list-group-stat">
      {t("groupTotal")}{" "}
      <bdi dir="ltr" className="font-semibold text-foreground">
        {trafficBytes(total, locale)}
      </bdi>
    </span>
  );
  // Every section has the same columns, so only the first one names them.
  const section = (
    group: ConnectionGroup,
    rows: UsageRow[],
    first: boolean,
  ) => {
    const total = rows.reduce((sum, r) => sum + cycleTotal(r), 0);
    return (
      <ListGroup
        key={group}
        group={group}
        count={rows.length}
        meta={
          group !== "archived" &&
          rows.some((r) => r.counter) &&
          totalStat(total)
        }
      >
        {body(group, rows, false, first)}
      </ListGroup>
    );
  };
  /** A GRE tunnel and its riders: the total is the tunnel's own bytes, which already include theirs. */
  const route = (
    key: string,
    tunnel: Inventory["resources"][number] | undefined,
    head: UsageRow | undefined,
    items: UsageRow[],
    first: boolean,
  ) => {
    const rows = head ? [head, ...items] : items;
    const total = tunnel
      ? head
        ? cycleTotal(head)
        : 0
      : items.reduce((sum, r) => sum + cycleTotal(r), 0);
    return (
      <RouteSection
        key={key}
        tunnel={tunnel}
        riders={items.length}
        meta={rows.some((r) => r.counter) && totalStat(total)}
      >
        {body(key, rows, Boolean(head), first)}
      </RouteSection>
    );
  };
  const body = (
    key: string,
    rows: UsageRow[],
    pinned = false,
    labelled = true,
  ) => {
    const open = expanded.has(key);
    // A route's tunnel stays above the forwards that ride on it.
    const head = rows[0] && pinned ? [rows[0]] : [];
    const sorted = [...head, ...rows.slice(head.length).sort(order[sort])];
    const visible = open ? sorted : sorted.slice(0, sectionSize);
    const max = largest(rows);
    return (
      <div className="usage-section @container">
        <div className="hidden @3xl:block">
          <Table className="usage-table table-fixed">
            <colgroup>
              <col className="w-[28%]" />
              <col className="w-[16%]" />
              <col />
              <col />
              <col className="w-16" />
            </colgroup>
            <TableHeader className={labelled ? undefined : "sr-only"}>
              <TableRow>
                {sortHead("name", t("name"))}
                <TableHead>{t("pulseSpeed")}</TableHead>
                {sortHead("usage", t("cycleTotals"))}
                {sortHead("quota", t("cycleQuota"))}
                <TableHead>
                  <span className="sr-only">{t("actions")}</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {visible.map((row) => (
                <TableRow key={row.id} className="usage-row">
                  <TableCell>{identity(row)}</TableCell>
                  <TableCell>
                    <LiveRateBadge
                      id={row.id}
                      name={rowName(row)}
                      className="is-column"
                    />
                  </TableCell>
                  <TableCell>
                    <UsageCycle row={row} max={max} />
                  </TableCell>
                  <TableCell>{quota(row)}</TableCell>
                  <TableCell className="text-end">{actions(row)}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
        <div className="usage-cards @3xl:hidden">
          {visible.map((row) => (
            <article key={row.id} className="usage-row">
              <header>
                {identity(row)}
                {actions(row)}
              </header>
              <div className="usage-field">
                <span>{t("pulseSpeed")}</span>
                <LiveRateBadge id={row.id} name={rowName(row)} />
              </div>
              <div className="usage-field is-wide">
                <span>{t("cycleTotals")}</span>
                <UsageCycle row={row} max={max} />
              </div>
              {row.policy?.limit ? (
                <div className="usage-field is-wide">
                  <span>{t("cycleQuota")}</span>
                  {quota(row)}
                </div>
              ) : null}
            </article>
          ))}
        </div>
        {rows.length > sectionSize && (
          <div className="usage-more">
            <Button
              variant="ghost"
              size="sm"
              onClick={() =>
                setExpanded((s) => {
                  const next = new Set(s);
                  if (open) next.delete(key);
                  else next.add(key);
                  return next;
                })
              }
            >
              {open
                ? t("showLess")
                : t("showAllN").replace("{n}", number(rows.length, locale))}
            </Button>
          </div>
        )}
      </div>
    );
  };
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
          onClick={p.onExport}
          disabled={!p.rows.length}
        >
          <Download data-icon="inline-start" />
          {t("exportCSV")}
        </Button>
      </header>
      <div className="health-toolbar">
        {hasGRE && <GroupViewSwitch value={view} onChange={setView} />}
        {!routes && kinds.length > 1 && (
          <Segmented
            label={t("groupKindLabel")}
            value={p.kind}
            onChange={(v) => p.onKind(v as UsageKind)}
            options={[
              {
                value: "all",
                label: t("groupAll"),
                count: number(p.rows.length - counts.archived, locale),
              },
              ...kinds.map((g) => {
                const Icon = groupIcons[g];
                return {
                  value: g,
                  label: t(`group_${g}`),
                  icon: <Icon aria-hidden />,
                  count: number(counts[g], locale),
                };
              }),
            ]}
          />
        )}
        <div className="connection-search health-search">
          <Search className="pointer-events-none absolute start-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            id="usage-search"
            aria-label={t("search")}
            placeholder={t("usageSearch")}
            value={p.query}
            onChange={(e) => p.onQuery(e.target.value)}
            className="ps-9"
          />
        </div>
      </div>
      {routes
        ? routes.map(({ tunnel, head, items }, i) =>
            route(tunnel?.id ?? "direct", tunnel, head, items, i === 0),
          )
        : sections.map(({ group, items }, i) => section(group, items, i === 0))}
      {!(routes ? routes.length : sections.length) &&
        !(counts.archived && p.kind === "all") && (
          <p className="rounded-lg border border-dashed p-6 text-center text-sm text-muted-foreground">
            {t("noTrackableResources")}
          </p>
        )}
      {counts.archived > 0 && p.kind === "all" && (
        <div className="usage-more">
          <Button
            variant="outline"
            size="sm"
            onClick={() => setShowRemoved((v) => !v)}
            aria-expanded={showRemoved}
          >
            {showRemoved
              ? t("groupHideRemoved")
              : t("groupShowRemoved").replace(
                  "{n}",
                  number(counts.archived, locale),
                )}
          </Button>
        </div>
      )}
    </section>
  );
}
