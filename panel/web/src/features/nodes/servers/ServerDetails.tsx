// One server in a dialog (a bottom sheet on phones): what it runs, its tunnels
// to the others, its connections, the checks from its side and its traffic.
import { useContext, type ReactNode } from "react";
import { Cable, ChevronDown, ChevronUp, Pencil } from "lucide-react";
import { ActionButton } from "@/components/help";
import { Address, EngineGlyph, Status } from "@/components/shared";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { StatusChip } from "@/features/connections/StatusChip";
import { stamp } from "@/features/health/format";
import { endpoint } from "@/lib/api";
import { focusContainer } from "@/lib/focus";
import { engineName } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { usePanelRoute } from "@/lib/use-panel-route";
import { FarSide, NodePressure } from "../FarSide";
import { operable } from "../hub-model";
import { NodeTraffic } from "../NodeTraffic";
import { linkTone, sidesOf } from "../links/link-model";
import type { ServerAct } from "./ServerActions";
import { ServerLoadBars, ServerNotes } from "./ServerParts";
import type { ServerRow } from "./server-model";

/** The server's tunnels to the others; each opens in its own list. */
function Tunnels({ row: { node, links } }: { row: ServerRow }) {
  const t = useT();
  const { updateParams } = usePanelRoute();
  if (!links.length)
    return <p className="pulse-note">{t("serverLinksNone")}</p>;
  return (
    <ul className="server-list">
      {links.map((link) => {
        const other = sidesOf(link).find((s) => s.node.id !== node.id)!;
        return (
          <li key={link.id}>
            <button
              type="button"
              onClick={() =>
                updateParams({
                  tab: "links",
                  node: "",
                  detail: "",
                  link: link.id,
                })
              }
            >
              <StatusChip tone={linkTone(link)} />
              <span className="server-list-text">
                <strong>
                  <bdi>{link.name}</bdi>
                </strong>
                <small>
                  <EngineGlyph engine={link.engine} className="size-3.5" />
                  <bdi>{engineName(link.engine)}</bdi> ·{" "}
                  <bdi>{other.node.name}</bdi>
                </small>
              </span>
            </button>
          </li>
        );
      })}
    </ul>
  );
}

function Connections({ row: { node } }: { row: ServerRow }) {
  const t = useT();
  const list = node.inventory?.connections ?? [];
  if (!list.length)
    return <p className="pulse-note">{t("serverConnectionsNone")}</p>;
  return (
    <ul className="server-list">
      {list.map((c) => (
        <li key={c.id}>
          <span className="server-list-text">
            <strong>
              <bdi>{c.name}</bdi>
            </strong>
            <small>
              <EngineGlyph engine={c.engine} className="size-3.5" />
              <bdi>{engineName(c.engine)}</bdi> ·{" "}
              <bdi dir="ltr" className="font-mono">
                {endpoint(c.bind, c.ports)}
              </bdi>
            </small>
          </span>
          <Status value={c.status || (c.enabled ? "configured" : "disabled")} />
        </li>
      ))}
    </ul>
  );
}

export function ServerDetails({
  row,
  act,
  onStep,
  onClose,
}: {
  row: ServerRow;
  act: ServerAct;
  /** Moves to the server before or after it in the list; absent at that end. */
  onStep: { previous?: () => void; next?: () => void };
  onClose: () => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { params, updateParams } = usePanelRoute();
  const { node } = row;
  const host = node.inventory?.host;
  const detail = params.get("detail") ?? "";
  const tab = (node.local
    ? ["connections"]
    : ["connections", "checks", "traffic"]
  ).includes(detail)
    ? detail
    : "summary";
  const step = (label: string, icon: ReactNode, go?: () => void) => (
    <ActionButton
      variant="ghost"
      size="icon-sm"
      label={t(label)}
      disabled={!go}
      onClick={go}
    >
      {icon}
    </ActionButton>
  );
  const facts: [string, ReactNode][] = [
    ["os", <bdi key="os">{host?.os || "—"}</bdi>],
    ["hubVersion", <bdi key="version">{node.version ?? "—"}</bdi>],
  ];
  if (!node.local)
    facts.push(
      ["lastSeen", stamp(node.last_seen, locale)],
      ["inventoryObserved", stamp(node.observed, locale)],
      [
        "serverRights",
        t(operable(node) ? "serverRightsFull" : "serverRightsReport"),
      ],
    );
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent
        closeLabel={t("close")}
        className="dialog-steady sm:max-w-3xl"
        onOpenAutoFocus={focusContainer}
      >
        <DialogHeader className="connection-panel-head">
          <StatusChip tone={row.tone} />
          <div className="min-w-0 flex-1">
            <DialogTitle className="truncate">
              <bdi>{node.name}</bdi>
            </DialogTitle>
            <DialogDescription className="text-xs">
              {t(node.local ? "localNode" : "remoteNode")}
            </DialogDescription>
          </div>
          {(onStep.previous || onStep.next) && (
            <div className="connection-panel-steps">
              {step("serverPrevious", <ChevronUp />, onStep.previous)}
              {step("serverNext", <ChevronDown />, onStep.next)}
            </div>
          )}
        </DialogHeader>
        <DialogBody className="connection-panel-body" key={node.id}>
          {row.notes.length > 0 && (
            <div className="grid gap-2">
              <ServerNotes notes={row.notes} />
              {row.notes.map(({ key }) => (
                <p
                  key={key}
                  className="text-body leading-relaxed text-muted-foreground"
                >
                  {t(`${key}Title`)}
                </p>
              ))}
            </div>
          )}
          {node.status === "offline" && (
            <p className="text-xs leading-6 text-muted-foreground">
              {t("nodeOfflineHelp")}
            </p>
          )}
          <Tabs
            value={tab}
            onValueChange={(next) =>
              updateParams({ detail: next === "summary" ? "" : next })
            }
            dir={locale === "fa" ? "rtl" : "ltr"}
            className="gap-5"
          >
            <TabsList layout="fill" aria-label={t("nodeDetails")}>
              <TabsTrigger value="summary">
                {t("connectionOverview")}
              </TabsTrigger>
              <TabsTrigger value="connections">{t("connections")}</TabsTrigger>
              {!node.local && (
                <TabsTrigger value="checks">{t("farSideTab")}</TabsTrigger>
              )}
              {!node.local && (
                <TabsTrigger value="traffic">{t("nodeTraffic")}</TabsTrigger>
              )}
            </TabsList>
            <TabsContent value="summary" className="flex flex-col gap-5">
              {node.probes ? (
                <NodePressure node={node} />
              ) : (
                <ServerLoadBars load={row.load} />
              )}
              <dl className="pulse-facts is-even">
                {facts.map(([key, value]) => (
                  <div key={key}>
                    <dt>{t(key)}</dt>
                    <dd className="tabular-nums">{value}</dd>
                  </div>
                ))}
              </dl>
              <section className="server-block">
                <h3>{t("serverAddresses")}</h3>
                <div className="flex min-w-0 flex-wrap gap-x-4">
                  {(host?.addresses ?? []).map((ip) => (
                    <Address key={ip}>{ip}</Address>
                  ))}
                  {!host?.addresses?.length && (
                    <p className="pulse-note">{t("notReported")}</p>
                  )}
                </div>
              </section>
              <section className="server-block">
                <h3>{t("links")}</h3>
                <Tunnels row={row} />
              </section>
            </TabsContent>
            <TabsContent value="connections">
              <Connections row={row} />
            </TabsContent>
            {!node.local && (
              <TabsContent value="checks" className="min-w-0">
                <FarSide node={node} />
              </TabsContent>
            )}
            {!node.local && (
              <TabsContent value="traffic" className="min-w-0">
                <NodeTraffic node={node} />
              </TabsContent>
            )}
          </Tabs>
        </DialogBody>
        <DialogFooter layout="summary">
          {!node.local && node.status !== "revoked" ? (
            <Button variant="ghost" onClick={() => act("rename", node)}>
              <Pencil data-icon="inline-start" />
              {t("serverRename")}
            </Button>
          ) : (
            <span />
          )}
          <div className="connection-panel-actions">
            <Button
              disabled={!operable(node)}
              onClick={() => act("connect", node)}
            >
              <Cable data-icon="inline-start" />
              {t("serverConnect")}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
