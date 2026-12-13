// The rows of one usage section: a table where there is room, cards on a
// narrow one. An item that is off says so in place of its speed, and a removed
// one says when it was last seen; both keep their usage, in quiet colors.
import { useContext, useState, type ReactNode } from "react";
import { ArrowDown } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableHeader,
  TableHead,
  TableBody,
  TableRow,
  TableCell,
} from "@/components/ui/table";
import { number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { LiveRateBadge } from "./live";
import { UsageCycle, UsageIdentity, UsageStateNote } from "./UsageCells";
import type { UsageSection } from "./usage-groups";
import {
  cycleTotal,
  sortRows,
  type UsageRow,
  type UsageSort,
} from "./usage-row";

/** Rows shown per section before "Show all". */
const sectionSize = 20;

export function UsageRows({
  section,
  sort,
  onSort,
  labelled,
  quota,
  actions,
  onOpen,
}: {
  section: UsageSection;
  sort: UsageSort;
  onSort: (sort: UsageSort) => void;
  /** Every section has the same columns, so only the first one names them. */
  labelled: boolean;
  quota: (row: UsageRow) => ReactNode;
  actions: (row: UsageRow) => ReactNode;
  onOpen: (id: string) => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const [open, setOpen] = useState(false);
  // A tunnel stays above the forwards that ride on it.
  const rows = [...section.head, ...sortRows(section.rows, sort)];
  const visible = open ? rows : rows.slice(0, sectionSize);
  // Each row's share of the busiest row in its section, as a quiet bar.
  const max = Math.max(1, ...rows.map(cycleTotal));
  const sortHead = (key: Exclude<UsageSort, "custom">, label: string) => (
    <TableHead
      aria-sort={
        sort === key ? (key === "name" ? "ascending" : "descending") : undefined
      }
    >
      <button
        type="button"
        className="usage-sort"
        data-active={sort === key || undefined}
        onClick={() => onSort(sort === key ? "custom" : key)}
      >
        {label}
        <ArrowDown aria-hidden />
      </button>
    </TableHead>
  );
  const identity = (row: UsageRow) => (
    <UsageIdentity row={row} onOpen={() => onOpen(row.id)} />
  );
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
              <TableRow
                key={row.id}
                className="usage-row"
                data-usage-state={row.state}
              >
                <TableCell>{identity(row)}</TableCell>
                <TableCell>
                  {row.state === "on" ? (
                    <LiveRateBadge
                      id={row.id}
                      name={row.name}
                      className="is-column"
                    />
                  ) : (
                    <UsageStateNote row={row} />
                  )}
                </TableCell>
                <TableCell>
                  <UsageCycle row={row} max={max} />
                </TableCell>
                <TableCell>{quota(row)}</TableCell>
                <TableCell>
                  <div className="usage-actions">{actions(row)}</div>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
      <div className="usage-cards @3xl:hidden">
        {visible.map((row) => (
          <article
            key={row.id}
            className="usage-row"
            data-usage-state={row.state}
          >
            <header>
              {identity(row)}
              <div className="usage-actions">{actions(row)}</div>
            </header>
            <div className="usage-field">
              <span>{t(row.state === "on" ? "pulseSpeed" : "status")}</span>
              {row.state === "on" ? (
                <LiveRateBadge id={row.id} name={row.name} />
              ) : (
                <UsageStateNote row={row} />
              )}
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
          <Button variant="ghost" size="sm" onClick={() => setOpen(!open)}>
            {open
              ? t("showLess")
              : t("showAllN").replace("{n}", number(rows.length, locale))}
          </Button>
        </div>
      )}
    </div>
  );
}
