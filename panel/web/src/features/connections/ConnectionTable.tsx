import {
  Fragment,
  lazy,
  Suspense,
  useContext,
  useEffect,
  useRef,
  useState,
  type CSSProperties,
} from "react";
import { ArrowUpDown, MoreHorizontal, Pencil, Power } from "lucide-react";
import { usePanelRoute } from "@/lib/use-panel-route";
import { ConnectionDetails } from "./ConnectionDetails";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { HelpTip } from "@/components/help";
import { engineName, number } from "@/lib/format";
import { LocaleContext } from "@/lib/i18n";
import { Blank, EngineGlyph, HealthMark, Status } from "@/components/shared";
import { RouteLine } from "./RouteLine";
import { routeColumns } from "./route-line";
import { StatusChip } from "./StatusChip";
import { ConnectionActions, ConnectionSwitch } from "./ConnectionActions";
import { ConnectionToolbar } from "./ConnectionToolbar";
import { SelectionBar } from "./SelectionBar";
import {
  connectionSort,
  connectionSorts,
  connectionStatus,
  filterConnections,
  sortConnections,
  statusFilter,
  statusFilters,
} from "@/lib/connection-filters";
import { ConfigurationDialog } from "../configuration/ConfigurationDialog";
import type { Connection, Inventory } from "@/lib/api";
import { useT } from "@/lib/i18n";
import { ReorderList } from "@/components/ReorderList";
import { ConnectionCard } from "./ConnectionCard";
import { healthState, useConnectionTone } from "./use-connection-tone";
import { LiveRateBadge } from "@/features/traffic/live";
import { useReorder } from "@/lib/use-reorder";
import { ConnectionBadges } from "@/features/check/ConnectionBadges";
import { exitGroups, pageOfGroups } from "@/lib/exit-groups";
import { useGroupView } from "@/lib/group-view";
import { useFlip } from "@/lib/use-flip";
import { useHealthView, useLoaded } from "@/features/operations/hooks";
import type { Listing } from "@/features/nodes/types";
import { ExitHeading } from "./ExitHeading";

import { PoolActions } from "./pool/actions";
import type { Choice } from "./pool/plan";
const PoolDialog = lazy(() => import("./pool/PoolDialog"));
const pageSize = 20;

const sortLabels = {
  custom: "sortCustom",
  name: "sortName",
  status: "sortStatus",
  engine: "sortEngine",
} as const;

export function ConnectionTable({
  connections,
  onAdd,
  onEdit,
  onDuplicate,
  run,
  inventory,
}: {
  connections: Connection[];
  onAdd: () => void;
  onEdit: (value: Connection) => void;
  onDuplicate?: (value: Connection) => void;
  run: (request: unknown) => Promise<void>;
  inventory?: Inventory;
}) {
  const t = useT();
  const reorder = useReorder("connections");
  const reordering = reorder.active;
  const health = useHealthView().value;
  const { firewall, toneOf } = useConnectionTone(health);
  const healthOf = (id: string) => healthState(health, id);
  const locale = useContext(LocaleContext);
  const { params, updateParams } = usePanelRoute();
  // Dialogs opened by address, so the command palette and the back button reach them.
  const config = connections.find((c) => c.id === params.get("config"));
  const setConfig = (row?: Connection) =>
    updateParams({ config: row?.id ?? "" }, Boolean(row));
  // A delete asked for by address (the command palette) confirms that one row.
  const removing = connections.find((c) => c.id === params.get("remove"));
  const query = params.get("q") || "";
  const status = statusFilter(params.get("status"));
  const sort = connectionSort(params.get("sort"));
  const setQuery = (q: string) => updateParams({ q });
  const details = connections.find((c) => c.id === params.get("connection"));
  const closeDetails = () =>
    updateParams({ connection: "", detail: "", saved: "" });
  const [selected, setSelected] = useState<string[]>([]);
  const [deleting, setDeleting] = useState(false);
  const [choice, choose] = useState<Choice>();
  const [busy, setBusy] = useState(false);
  const [menuFor, setMenuFor] = useState<string>();
  // Phone cards show checkboxes only in selection mode (long press or
  // "Select"); the table always has them. Reordering is its own mode.
  const [selecting, setSelecting] = useState(false);
  const [pageIndex, setPageIndex] = useState(0);
  const shown = filterConnections(sortConnections(connections, sort, locale), {
    status,
    query,
  });
  const pageCount = Math.max(1, Math.ceil(shown.length / pageSize)),
    currentPage = Math.min(pageIndex, pageCount - 1),
    from = currentPage * pageSize;
  // One flat list, or the same rows under the server each one leaves for.
  const [view, setView] = useGroupView("connections");
  const { value: nodes } = useLoaded<Listing>("nodes", () => 60);
  const groups = exitGroups(
    shown,
    inventory?.resources ?? [],
    inventory?.host.addresses ?? [],
    nodes?.nodes,
  );
  const grouped = view === "route" && groups.length > 0;
  const listed = grouped ? groups.flatMap((g) => g.items) : shown;
  const sections = grouped
    ? pageOfGroups(groups, from, pageSize)
    : [{ group: undefined, items: shown.slice(from, from + pageSize) }];
  // Rows glide to their place after a sort or a saved order.
  const rows = useRef<HTMLTableSectionElement>(null),
    cards = useRef<HTMLDivElement>(null);
  const sequence = sections.flatMap((s) => s.items.map((c) => c.id)).join();
  useFlip(rows, sequence, String(grouped));
  useFlip(cards, sequence, String(grouped));
  const at = details ? listed.findIndex((c) => c.id === details.id) : -1;
  const stepTo = (index: number) =>
    at >= 0 && listed[index]
      ? () => updateParams({ connection: listed[index].id, saved: "" })
      : undefined;
  const toggle = (row: Connection) =>
    void action(row.enabled ? "disable" : "enable", [row]).catch(() => {});
  // `swipe` marks the phone card, whose menu a swipe can also open.
  const actions = (row: Connection, swipe = false) => (
    <ConnectionActions
      row={row}
      busy={busy}
      onConfig={() => setConfig(row)}
      onDetails={() => updateParams({ connection: row.id }, true)}
      onEdit={onEdit}
      onDuplicate={onDuplicate}
      onDelete={() => {
        setSelected([row.id]);
        setDeleting(true);
      }}
      onToggle={() => toggle(row)}
      run={run}
      {...(swipe && {
        bar: true,
        menuOpen: menuFor === row.id,
        onMenuOpenChange: (open: boolean) =>
          setMenuFor(open ? row.id : undefined),
      })}
    />
  );
  const picked = connections.filter((row) => selected.includes(row.id));
  const doomed = removing ? [removing] : picked;
  const confirming = deleting || Boolean(removing);
  const stopDeleting = () => {
    setDeleting(false);
    updateParams({ remove: "" });
  };
  const shownIds = shown.map((row) => row.id);
  const isSelected = (id: string) => selected.includes(id);
  const setRowSelected = (id: string, on: boolean) =>
    setSelected((current) =>
      on ? [...new Set([...current, id])] : current.filter((x) => x !== id),
    );
  const stopSelecting = () => {
    setSelecting(false);
    setSelected([]);
  };
  // Escape leaves selection mode, as the bar's close button does.
  useEffect(() => {
    if (!selecting) return;
    const key = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !event.defaultPrevented) {
        setSelecting(false);
        setSelected([]);
      }
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [selecting]);
  const startReordering = () => {
    stopSelecting();
    // Reordering shows the custom order; a sort would hide each move.
    if (sort !== "custom") updateParams({ sort: "" });
    reorder.start();
  };
  // Reordering a filtered list moves those rows among their own positions in
  // the full, saved order (all engines).
  const everything = (inventory?.connections ?? connections).map((c) => c.id);
  const columns = routeColumns(connections, t);
  async function action(operation: string, rows = picked) {
    setBusy(true);
    try {
      await run({
        action: operation,
        selected: rows.map((row) => ({ id: row.id, revision: row.revision })),
      });
      stopSelecting();
      stopDeleting();
    } finally {
      setBusy(false);
    }
  }
  const canManage = inventory?.capabilities.some((c) => c.pool_actions);
  const table = (
    <div
      className="@container flex min-w-0 flex-col gap-4"
      style={columns as CSSProperties}
    >
      {reordering ? (
        <ReorderList
          label={t("reorderConnections")}
          items={listed.map((row) => ({
            id: row.id,
            label: row.name,
            leading: <StatusChip tone={toneOf(row)} />,
            meta: (
              <>
                <EngineGlyph engine={row.engine} className="size-3.5" />
                <bdi>{engineName(row.engine)}</bdi>
                <bdi dir="ltr" className="font-mono">
                  {row.ports}
                </bdi>
              </>
            ),
          }))}
          onSave={(next) =>
            reorder.save(
              everything,
              listed.map((row) => row.id),
              next,
            )
          }
          onCancel={reorder.stop}
        />
      ) : (
        <>
          <ConnectionToolbar
            title={t("connections")}
            query={query}
            onQuery={(q) => {
              setQuery(q);
              setPageIndex(0);
            }}
            filters={[
              {
                id: "status",
                label: t("status"),
                value: status,
                fallback: "all",
                options: statusFilters.map((id) => ({
                  value: id,
                  label: t(id === "all" ? "allStatuses" : id),
                })),
                onChange: (status) => {
                  updateParams({ status: status === "all" ? "" : status });
                  setPageIndex(0);
                },
              },
              {
                id: "sort",
                label: t("sortBy"),
                value: sort,
                fallback: "custom",
                options: connectionSorts.map((id) => ({
                  value: id,
                  label: t(sortLabels[id]),
                })),
                onChange: (sort) => {
                  updateParams({ sort: sort === "custom" ? "" : sort });
                  setPageIndex(0);
                },
              },
            ]}
            view={
              connections.length > 1
                ? {
                    id: "view",
                    label: t("connectionView"),
                    value: view,
                    fallback: "kind",
                    options: [
                      { value: "kind", label: t("connectionViewList") },
                      { value: "route", label: t("connectionViewExit") },
                    ],
                    onChange: (next) => {
                      setView(next === "route" ? "route" : "kind");
                      setPageIndex(0);
                    },
                  }
                : undefined
            }
            count={t("connectionCount").replace(
              "{n}",
              number(shown.length, locale),
            )}
            selecting={selecting}
            onSelecting={
              shown.length > 0
                ? (on) => (on ? setSelecting(true) : stopSelecting())
                : undefined
            }
            reorder={
              shown.length > 1
                ? [
                    {
                      id: "reorder",
                      label: t("reorder"),
                      icon: <ArrowUpDown />,
                      onSelect: startReordering,
                    },
                  ]
                : undefined
            }
          />

          {shown.length === 0 ? (
            <Blank
              onAdd={onAdd}
              onReset={() => updateParams({ q: "", status: "" })}
              filtered={query !== "" || status !== "all"}
            />
          ) : (
            <>
              <div ref={cards} className="connection-cards @3xl:hidden">
                {sections.map(({ group, items }) => (
                  <Fragment key={group?.key ?? "all"}>
                    {group && <ExitHeading group={group} />}
                    {items.map((row) => (
                      <div key={row.id} data-flip={row.id} className="min-w-0">
                        <ConnectionCard
                          row={row}
                          tone={toneOf(row)}
                          status={connectionStatus(row)}
                          health={health}
                          power={
                            <ConnectionSwitch
                              row={row}
                              busy={busy}
                              onToggle={() => toggle(row)}
                            />
                          }
                          badges={
                            <ConnectionBadges row={row} firewall={firewall} />
                          }
                          actions={actions(row, true)}
                          swipe={{
                            end: [
                              {
                                id: "toggle",
                                label: t(row.enabled ? "turnOff" : "turnOn"),
                                icon: <Power />,
                                tone: row.enabled ? "warn" : "ok",
                                onSelect: () => !busy && toggle(row),
                              },
                              {
                                id: "edit",
                                label: t("edit"),
                                icon: <Pencil />,
                                tone: "primary",
                                onSelect: () => onEdit(row),
                              },
                            ],
                            start: [
                              {
                                id: "more",
                                label: t("moreNavigation"),
                                icon: <MoreHorizontal />,
                                onSelect: () => setMenuFor(row.id),
                              },
                            ],
                          }}
                          selecting={selecting}
                          selected={isSelected(row.id)}
                          onSelectedChange={(on) => setRowSelected(row.id, on)}
                          onOpen={() =>
                            updateParams({ connection: row.id }, true)
                          }
                        />
                      </div>
                    ))}
                  </Fragment>
                ))}
              </div>
              <div className="table-frame hidden @3xl:block">
                <Table className="table-fixed">
                  <colgroup>
                    <col style={{ width: 44 }} />
                    {/* A wide table gives the room of short names to the wire. */}
                    <col className="w-[24%] @[60rem]:w-[20%]" />
                    <col />
                    <col style={{ width: 134 }} />
                    <col style={{ width: 136 }} />
                  </colgroup>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-10">
                        <Checkbox
                          aria-label={t("selectAll")}
                          checked={
                            shown.length > 0 &&
                            shown.every((row) => selected.includes(row.id))
                              ? true
                              : shown.some((row) => selected.includes(row.id))
                                ? "indeterminate"
                                : false
                          }
                          onCheckedChange={(checked) =>
                            setSelected(
                              checked
                                ? [
                                    ...new Set([
                                      ...selected,
                                      ...shown.map((row) => row.id),
                                    ]),
                                  ]
                                : selected.filter(
                                    (id) => !shown.some((row) => row.id === id),
                                  ),
                            )
                          }
                        />
                      </TableHead>

                      <TableHead>{t("name")}</TableHead>
                      <TableHead>{t("route")}</TableHead>
                      <TableHead>{t("status")}</TableHead>
                      <TableHead className="text-end">{t("actions")}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody ref={rows}>
                    {sections.map(({ group, items }) => (
                      <Fragment key={group?.key ?? "all"}>
                        {group && (
                          <TableRow className="exit-row">
                            <TableCell colSpan={5}>
                              <ExitHeading group={group} />
                            </TableCell>
                          </TableRow>
                        )}
                        {items.map((row) => (
                          <TableRow
                            key={row.id}
                            data-flip={row.id}
                            data-state={
                              isSelected(row.id) ? "selected" : undefined
                            }
                          >
                            <TableCell>
                              <Checkbox
                                checked={isSelected(row.id)}
                                aria-label={`${t("selectConnection")} ${row.name}`}
                                onCheckedChange={(checked) =>
                                  setRowSelected(row.id, checked === true)
                                }
                              />
                            </TableCell>

                            <TableCell>
                              <div className="flex min-w-0 items-center gap-3">
                                <StatusChip tone={toneOf(row)} />
                                <div className="flex min-w-0 flex-col items-start gap-0.5">
                                  <button
                                    type="button"
                                    className="connection-name bidi-name"
                                    onClick={() =>
                                      updateParams({ connection: row.id }, true)
                                    }
                                  >
                                    {row.name}
                                  </button>
                                  <span className="flex items-center gap-1 text-xs text-muted-foreground">
                                    <EngineGlyph
                                      engine={row.engine}
                                      className="size-3.5"
                                    />
                                    <bdi>{engineName(row.engine)}</bdi>
                                    <HelpTip
                                      label={t("connectionID")}
                                    >{`${t("connectionID")}: ${row.id}`}</HelpTip>
                                  </span>
                                  <ConnectionBadges
                                    row={row}
                                    firewall={firewall}
                                  />
                                </div>
                              </div>
                            </TableCell>
                            <TableCell className="whitespace-normal">
                              <RouteLine
                                connection={row}
                                tone={toneOf(row)}
                                health={health}
                              />
                            </TableCell>
                            <TableCell>
                              <span className="flex items-center gap-2">
                                <HealthMark status={healthOf(row.id)} />
                                <Status
                                  value={connectionStatus(row)}
                                  tone={toneOf(row)}
                                />
                              </span>
                              <LiveRateBadge
                                id={row.id}
                                name={row.name}
                                className="is-column mt-1.5"
                              />
                            </TableCell>
                            <TableCell>{actions(row)}</TableCell>
                          </TableRow>
                        ))}
                      </Fragment>
                    ))}
                  </TableBody>
                </Table>
              </div>
            </>
          )}
        </>
      )}
      <SelectionBar
        count={picked.length}
        open={selecting && !reordering}
        onSelectAll={
          shown.every((row) => isSelected(row.id))
            ? undefined
            : () => setSelected(shownIds)
        }
        busy={busy}
        onEnable={() => void action("enable").catch(() => {})}
        onDisable={() => void action("disable").catch(() => {})}
        onDelete={() => setDeleting(true)}
        onClear={stopSelecting}
      />
      {!reordering && pageCount > 1 && (
        <div className="flex items-center justify-between gap-3">
          <span className="text-xs text-muted-foreground">
            <bdi>
              {currentPage + 1} / {pageCount}
            </bdi>
          </span>
          <div className="flex gap-2">
            <Button
              variant="outline"
              size="sm"
              disabled={currentPage === 0}
              onClick={() => setPageIndex(currentPage - 1)}
            >
              {t("previousPage")}
            </Button>
            <Button
              variant="outline"
              size="sm"
              disabled={currentPage === pageCount - 1}
              onClick={() => setPageIndex(currentPage + 1)}
            >
              {t("nextPage")}
            </Button>
          </div>
        </div>
      )}
      {details && (
        <ConnectionDetails
          row={details}
          tone={toneOf(details)}
          health={health}
          firewall={firewall}
          onStep={{ previous: stepTo(at - 1), next: stepTo(at + 1) }}
          onDuplicate={
            onDuplicate &&
            (() => {
              closeDetails();
              onDuplicate(details);
            })
          }
          hostname={inventory?.host.hostname ?? ""}
          run={run}
          onClose={closeDetails}
          onEdit={() => {
            closeDetails();
            onEdit(details);
          }}
          onConfig={() => {
            closeDetails();
            setConfig(details);
          }}
        />
      )}
      {config && (
        <ConfigurationDialog
          resource={config}
          run={run}
          onClose={() => setConfig(undefined)}
        />
      )}
      <Dialog
        open={confirming}
        onOpenChange={(open) =>
          !busy && (open ? setDeleting(true) : stopDeleting())
        }
      >
        <DialogContent closeLabel={t("close")}>
          <DialogHeader>
            <DialogTitle>{t("confirmDelete")}</DialogTitle>
            <DialogDescription>{t("deleteDesc")}</DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-2">
            {doomed.map((row) => (
              <code key={row.id} dir="ltr">
                {row.id} · {row.name} · :{row.ports}
              </code>
            ))}
          </div>
          <DialogFooter>
            <Button variant="outline" disabled={busy} onClick={stopDeleting}>
              {t("cancel")}
            </Button>
            <Button
              variant="destructive"
              disabled={busy || doomed.length === 0}
              onClick={() => void action("delete", doomed).catch(() => {})}
            >
              {t(busy ? "working" : "delete")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
  return (
    <PoolActions.Provider value={canManage && !busy ? choose : undefined}>
      {table}
      {choice && (
        <Suspense fallback={null}>
          <PoolDialog
            choice={choice}
            run={run}
            onClose={() => choose(undefined)}
          />
        </Suspense>
      )}
    </PoolActions.Provider>
  );
}
