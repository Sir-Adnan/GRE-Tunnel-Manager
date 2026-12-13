// The servers as rows: a table on wide panes, cards on narrow ones, in the
// shape of the Connections list.
import { useContext, useRef, useState } from "react";
import { Cable, Info, MoreHorizontal } from "lucide-react";
import { Status } from "@/components/shared";
import { SwipeActions } from "@/components/SwipeActions";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { StatusChip } from "@/features/connections/StatusChip";
import { stamp } from "@/features/health/format";
import { number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { useFlip } from "@/lib/use-flip";
import { operable } from "../hub-model";
import { ServerActions, type ServerAct } from "./ServerActions";
import { ServerLoadBars, ServerNotes } from "./ServerParts";
import type { ServerRow } from "./server-model";

/** The address, the release and whose server it is, under its name. */
function Facts({ row: { node, address } }: { row: ServerRow }) {
  const t = useT();
  return (
    <>
      <bdi dir="ltr" className="font-mono">
        {address || t("notReported")}
      </bdi>
      {node.version && <bdi>v{node.version}</bdi>}
      {node.local && <span className="server-here">{t("serverHere")}</span>}
    </>
  );
}

/** Tunnels and connections in numbers; the tunnels open their list. */
function Counts({ row, act }: { row: ServerRow; act: ServerAct }) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { node, links } = row;
  return (
    <span className="server-counts">
      <button
        type="button"
        disabled={!links.length}
        onClick={() => act("links", node)}
      >
        <strong>{number(links.length, locale)}</strong> {t("serverTunnels")}
      </button>
      <span>
        <strong>
          {number(node.inventory?.connections?.length ?? 0, locale)}
        </strong>{" "}
        {t("serverForwards")}
      </span>
    </span>
  );
}

function Seen({ row: { node } }: { row: ServerRow }) {
  const t = useT(),
    locale = useContext(LocaleContext);
  if (node.local || !node.last_seen) return null;
  return (
    <time dateTime={node.last_seen} className="server-seen">
      {stamp(node.last_seen, locale)}
      <span className="sr-only"> · {t("lastSeen")}</span>
    </time>
  );
}

export function ServerTable({
  rows,
  act,
}: {
  rows: ServerRow[];
  act: ServerAct;
}) {
  const t = useT();
  const [menuFor, setMenuFor] = useState<string>();
  const table = useRef<HTMLTableSectionElement>(null),
    cards = useRef<HTMLDivElement>(null);
  const sequence = rows.map((row) => row.node.id).join();
  useFlip(table, sequence, "");
  useFlip(cards, sequence, "");
  const name = (row: ServerRow) => (
    <button
      type="button"
      className="connection-name bidi-name"
      onClick={() => act("details", row.node)}
    >
      {row.node.name}
    </button>
  );
  return (
    <>
      <div ref={cards} className="connection-cards @3xl:hidden">
        {rows.map((row) => {
          const { node } = row;
          return (
            <div key={node.id} data-flip={node.id} className="min-w-0">
              <SwipeActions
                end={[
                  ...(operable(node)
                    ? [
                        {
                          id: "connect",
                          label: t("serverConnect"),
                          icon: <Cable />,
                          tone: "primary" as const,
                          onSelect: () => act("connect", node),
                        },
                      ]
                    : []),
                  {
                    id: "details",
                    label: t("detailsShort"),
                    icon: <Info />,
                    onSelect: () => act("details", node),
                  },
                ]}
                start={[
                  {
                    id: "more",
                    label: t("moreNavigation"),
                    icon: <MoreHorizontal />,
                    onSelect: () => setMenuFor(node.id),
                  },
                ]}
              >
                <article className="connection-card">
                  <div className="connection-card-header">
                    <StatusChip tone={row.tone} />
                    <div className="connection-card-identity">
                      {name(row)}
                      <span className="connection-card-facts">
                        <Facts row={row} />
                      </span>
                    </div>
                    <span className="pe-1.5">
                      <Status
                        value={`node_${node.status}`}
                        tone={row.tone}
                        plain
                      />
                    </span>
                  </div>
                  <ServerLoadBars load={row.load} />
                  <div className="server-card-foot">
                    <Counts row={row} act={act} />
                    <Seen row={row} />
                  </div>
                  <ServerNotes notes={row.notes} />
                  <ServerActions
                    bar
                    row={row}
                    act={act}
                    menuOpen={menuFor === node.id}
                    onMenuOpenChange={(open) =>
                      setMenuFor(open ? node.id : undefined)
                    }
                  />
                </article>
              </SwipeActions>
            </div>
          );
        })}
      </div>
      <div className="table-frame hidden @3xl:block">
        <Table className="table-fixed">
          <colgroup>
            <col className="w-[34%]" />
            <col />
            <col className="w-[16%]" />
            <col className="w-[18%]" />
            <col style={{ width: 136 }} />
          </colgroup>
          <TableHeader>
            <TableRow>
              <TableHead>{t("server")}</TableHead>
              <TableHead>{t("serverLoad")}</TableHead>
              <TableHead>{t("serverCarries")}</TableHead>
              <TableHead>{t("status")}</TableHead>
              <TableHead className="text-end">{t("actions")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody ref={table}>
            {rows.map((row) => (
              <TableRow key={row.node.id} data-flip={row.node.id}>
                <TableCell>
                  <div className="flex min-w-0 items-center gap-3">
                    <StatusChip tone={row.tone} />
                    <div className="flex min-w-0 flex-col items-start gap-0.5">
                      {name(row)}
                      <span className="server-facts">
                        <Facts row={row} />
                      </span>
                      <ServerNotes notes={row.notes} />
                    </div>
                  </div>
                </TableCell>
                <TableCell>
                  <ServerLoadBars load={row.load} />
                </TableCell>
                <TableCell className="whitespace-normal">
                  <Counts row={row} act={act} />
                </TableCell>
                <TableCell className="whitespace-normal">
                  <span className="flex flex-col items-start gap-1">
                    <Status value={`node_${row.node.status}`} tone={row.tone} />
                    <Seen row={row} />
                  </span>
                </TableCell>
                <TableCell>
                  <ServerActions row={row} act={act} />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    </>
  );
}
