// The tunnels of one kind as rows: a table on wide panes, cards on narrow
// ones, with the same parts and columns as the Connections list.
import { useRef, useState, type CSSProperties } from "react";
import { MoreHorizontal, Pencil, Power } from "lucide-react";
import { EngineGlyph, HealthMark, Status } from "@/components/shared";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { StatusChip } from "@/features/connections/StatusChip";
import { LiveRateBadge } from "@/features/traffic/live";
import type { Resource } from "@/lib/api";
import { engineName } from "@/lib/format";
import { useT } from "@/lib/i18n";
import { useFlip } from "@/lib/use-flip";
import {
  isOn,
  tunnelColumns,
  tunnelKind,
  type TunnelNote,
  type TunnelRow,
} from "./model";
import {
  TunnelActions,
  TunnelSwitch,
  type TunnelCommand,
} from "./TunnelActions";
import { TunnelCard } from "./TunnelCard";
import { TunnelNotes } from "./TunnelNotes";
import { TunnelRoute } from "./TunnelRoute";

export function TunnelTable({
  rows,
  busy,
  act,
  notesOf,
  healthOf,
}: {
  rows: TunnelRow[];
  busy: boolean;
  act: (command: TunnelCommand, resource: Resource) => void;
  notesOf: (resource: Resource) => TunnelNote[];
  healthOf: (id: string) => string;
}) {
  const t = useT();
  const [menuFor, setMenuFor] = useState<string>();
  // Rows glide to their place after a sort or a saved order.
  const table = useRef<HTMLTableSectionElement>(null),
    cards = useRef<HTMLDivElement>(null);
  const sequence = rows.map((row) => row.resource.id).join();
  useFlip(table, sequence, "");
  useFlip(cards, sequence, "");
  return (
    <div style={tunnelColumns(rows) as CSSProperties} className="contents">
      <div ref={cards} className="connection-cards @3xl:hidden">
        {rows.map((row) => {
          const r = row.resource;
          return (
            <div key={r.id} data-flip={r.id} className="min-w-0">
              <TunnelCard
                row={row}
                notes={notesOf(r)}
                power={<TunnelSwitch resource={r} busy={busy} act={act} />}
                actions={
                  <TunnelActions
                    bar
                    resource={r}
                    busy={busy}
                    act={act}
                    menuOpen={menuFor === r.id}
                    onMenuOpenChange={(open) =>
                      setMenuFor(open ? r.id : undefined)
                    }
                  />
                }
                swipe={{
                  end: [
                    {
                      id: "toggle",
                      label: t(isOn(r) ? "turnOff" : "turnOn"),
                      icon: <Power />,
                      tone: isOn(r) ? "warn" : "ok",
                      onSelect: () => !busy && act("toggle", r),
                    },
                    {
                      id: "edit",
                      label: t("edit"),
                      icon: <Pencil />,
                      tone: "primary",
                      onSelect: () => act("edit", r),
                    },
                  ],
                  start: [
                    {
                      id: "more",
                      label: t("moreNavigation"),
                      icon: <MoreHorizontal />,
                      onSelect: () => setMenuFor(r.id),
                    },
                  ],
                }}
                onOpen={() => act("details", r)}
              />
            </div>
          );
        })}
      </div>
      <div className="table-frame hidden @3xl:block">
        <Table className="table-fixed">
          <colgroup>
            <col className="w-[25%] @[60rem]:w-[22%]" />
            <col />
            <col style={{ width: 134 }} />
            <col style={{ width: 136 }} />
          </colgroup>
          <TableHeader>
            <TableRow>
              <TableHead>{t("name")}</TableHead>
              <TableHead>{t("route")}</TableHead>
              <TableHead>{t("status")}</TableHead>
              <TableHead className="text-end">{t("actions")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody ref={table}>
            {rows.map((row) => {
              const r = row.resource;
              const kind = tunnelKind(r, t);
              return (
                <TableRow key={r.id} data-flip={r.id}>
                  <TableCell>
                    <div className="flex min-w-0 items-center gap-3">
                      <StatusChip tone={row.tone} />
                      <div className="flex min-w-0 flex-col items-start gap-0.5">
                        <button
                          type="button"
                          className="connection-name bidi-name"
                          onClick={() => act("details", r)}
                        >
                          {r.name}
                        </button>
                        <span className="flex max-w-full min-w-0 flex-wrap items-center gap-x-1 text-xs text-muted-foreground">
                          <EngineGlyph engine={r.engine} className="size-3.5" />
                          <bdi>{engineName(r.engine)}</bdi>
                          {kind && (
                            <>
                              · <bdi>{kind}</bdi>
                            </>
                          )}
                        </span>
                        <TunnelNotes notes={notesOf(r)} />
                      </div>
                    </div>
                  </TableCell>
                  <TableCell className="whitespace-normal">
                    <TunnelRoute row={row} />
                  </TableCell>
                  <TableCell>
                    <span className="flex items-center gap-2">
                      <HealthMark status={healthOf(r.id)} />
                      <Status value={r.status} tone={row.tone} />
                    </span>
                    <LiveRateBadge
                      id={r.id}
                      name={r.name}
                      className="is-column mt-1.5"
                    />
                  </TableCell>
                  <TableCell>
                    <TunnelActions resource={r} busy={busy} act={act} />
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </div>
    </div>
  );
}
