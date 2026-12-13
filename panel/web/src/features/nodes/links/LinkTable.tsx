// The tunnels between servers as rows: a table on wide panes, cards on narrow
// ones, in the same columns as the tunnel and connection lists.
import { useRef, useState, type CSSProperties } from "react";
import { MoreHorizontal, Pencil, Power } from "lucide-react";
import { EngineGlyph, HealthMark, Status } from "@/components/shared";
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
import { LiveRateBadge } from "@/features/traffic/live";
import { tunnelColumns } from "@/features/tunnels/model";
import { engineName } from "@/lib/format";
import { useT } from "@/lib/i18n";
import { useFlip } from "@/lib/use-flip";
import { LinkActions, LinkSwitch, type LinkAct } from "./LinkActions";
import {
  linkEnds,
  linkKind,
  linkOn,
  localEnd,
  missingSide,
  type LinkRow,
} from "./link-model";
import { LinkNotes, LinkRoute } from "./LinkParts";

/** The state in a word, for both ends together. */
function LinkStatus({ row, plain }: { row: LinkRow; plain?: boolean }) {
  return (
    <Status
      value={row.tone === "ok" ? "active" : `linkTone_${row.tone}`}
      tone={row.tone}
      plain={plain}
    />
  );
}

function Kind({ row }: { row: LinkRow }) {
  const t = useT();
  const kind = linkKind(row.link, t);
  return (
    <>
      <EngineGlyph engine={row.link.engine} className="size-3.5" />
      <bdi>{engineName(row.link.engine)}</bdi>
      {kind && (
        <>
          · <bdi>{kind}</bdi>
        </>
      )}
    </>
  );
}

export function LinkTable({
  rows,
  busyOf,
  act,
  healthOf,
}: {
  rows: LinkRow[];
  /** A job is changing this link now. */
  busyOf: (row: LinkRow) => boolean;
  act: LinkAct;
  healthOf: (id: string) => string;
}) {
  const t = useT();
  const [menuFor, setMenuFor] = useState<string>();
  // Rows glide to their place after a sort.
  const table = useRef<HTMLTableSectionElement>(null),
    cards = useRef<HTMLDivElement>(null);
  const sequence = rows.map((row) => row.link.id).join();
  useFlip(table, sequence, "");
  useFlip(cards, sequence, "");
  return (
    <div
      style={
        tunnelColumns(rows.map((row) => linkEnds(row.link))) as CSSProperties
      }
      className="contents"
    >
      <div ref={cards} className="connection-cards @3xl:hidden">
        {rows.map((row) => {
          const { link } = row;
          const busy = busyOf(row);
          const on = linkOn(link);
          return (
            <div key={link.id} data-flip={link.id} className="min-w-0">
              <SwipeActions
                end={[
                  ...(missingSide(link)
                    ? []
                    : [
                        {
                          id: "toggle",
                          label: t(on ? "turnOff" : "turnOn"),
                          icon: <Power />,
                          tone: on ? ("warn" as const) : ("ok" as const),
                          onSelect: () => !busy && act("toggle", link),
                        },
                      ]),
                  {
                    id: "edit",
                    label: t("edit"),
                    icon: <Pencil />,
                    tone: "primary",
                    onSelect: () => !busy && act("edit", link),
                  },
                ]}
                start={[
                  {
                    id: "more",
                    label: t("moreNavigation"),
                    icon: <MoreHorizontal />,
                    onSelect: () => setMenuFor(link.id),
                  },
                ]}
              >
                <article className="connection-card">
                  <div className="connection-card-header">
                    <StatusChip tone={row.tone} />
                    <div className="connection-card-identity">
                      <button
                        type="button"
                        className="connection-name bidi-name"
                        onClick={() => act("details", link)}
                      >
                        {link.name}
                      </button>
                      <span className="connection-card-facts">
                        <Kind row={row} />
                        <LinkStatus row={row} plain />
                      </span>
                    </div>
                    <LinkSwitch link={link} busy={busy} act={act} />
                  </div>
                  <LinkRoute row={row} speed />
                  <LinkNotes notes={row.notes} />
                  <LinkActions
                    bar
                    row={row}
                    busy={busy}
                    act={act}
                    menuOpen={menuFor === link.id}
                    onMenuOpenChange={(open) =>
                      setMenuFor(open ? link.id : undefined)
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
            <col className="w-[27%] @[60rem]:w-[24%]" />
            <col />
            <col style={{ width: 134 }} />
            <col style={{ width: 136 }} />
          </colgroup>
          <TableHeader>
            <TableRow>
              <TableHead>{t("name")}</TableHead>
              <TableHead>{t("linkRoute")}</TableHead>
              <TableHead>{t("status")}</TableHead>
              <TableHead className="text-end">{t("actions")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody ref={table}>
            {rows.map((row) => {
              const { link } = row;
              const here = localEnd(link)?.id;
              return (
                <TableRow key={link.id} data-flip={link.id}>
                  <TableCell>
                    <div className="flex min-w-0 items-center gap-3">
                      <StatusChip tone={row.tone} />
                      <div className="flex min-w-0 flex-col items-start gap-0.5">
                        <button
                          type="button"
                          className="connection-name bidi-name"
                          onClick={() => act("details", link)}
                        >
                          {link.name}
                        </button>
                        <span className="flex max-w-full min-w-0 flex-wrap items-center gap-x-1 text-xs text-muted-foreground">
                          <Kind row={row} />
                        </span>
                        <LinkNotes notes={row.notes} />
                      </div>
                    </div>
                  </TableCell>
                  <TableCell className="whitespace-normal">
                    <LinkRoute row={row} />
                  </TableCell>
                  <TableCell>
                    <span className="flex items-center gap-2">
                      {here && <HealthMark status={healthOf(here)} />}
                      <LinkStatus row={row} />
                    </span>
                    {here && (
                      <LiveRateBadge
                        id={here}
                        name={link.name}
                        className="is-column mt-1.5"
                      />
                    )}
                  </TableCell>
                  <TableCell>
                    <LinkActions row={row} busy={busyOf(row)} act={act} />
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
