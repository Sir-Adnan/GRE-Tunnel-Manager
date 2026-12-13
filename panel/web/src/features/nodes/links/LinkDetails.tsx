// One tunnel between two servers in a dialog (a bottom sheet on phones): how
// it does, what each server has of it, and the tests that can run.
import { useContext, type ReactNode } from "react";
import {
  ArrowUpRight,
  ChevronDown,
  ChevronUp,
  Pencil,
  Server,
  Wrench,
} from "lucide-react";
import { CopyButton } from "@/components/CopyButton";
import { ActionButton } from "@/components/help";
import { EngineGlyph, Status } from "@/components/shared";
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
import {
  HealthBlock,
  SpeedBlock,
  UsageBlock,
} from "@/features/connections/pulse-blocks";
import { StatusChip } from "@/features/connections/StatusChip";
import { GreApplyMtu } from "@/features/gre/context";
import { milliseconds } from "@/features/health/format";
import { MTUTest, QualityTest } from "@/features/health/TunnelTools";
import type { HealthView } from "@/features/operations/types";
import { focusContainer } from "@/lib/focus";
import { engineName } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { usePanelRoute } from "@/lib/use-panel-route";
import { SpeedRun } from "../SpeedRun";
import type { LinkAct } from "./LinkActions";
import { LinkNotes, LinkRoute } from "./LinkParts";
import {
  isGRELink,
  linkFacts,
  linkKind,
  linkProbe,
  localEnd,
  missingSide,
  sidesOf,
  usersPort,
  type LinkRow,
  type LinkSide,
} from "./link-model";

function Facts({ rows }: { rows: [string, ReactNode][] }) {
  const t = useT();
  return (
    <dl className="pulse-facts is-even">
      {rows.map(([key, value]) => (
        <div key={key}>
          <dt>{t(key)}</dt>
          <dd className="tabular-nums">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

const copy = (value?: string | number) =>
  value ? (
    <CopyButton
      variant="ghost"
      size="sm"
      dir="ltr"
      className="-ms-2 h-auto max-w-[calc(100%+0.5rem)] min-w-0 text-start font-mono [overflow-wrap:anywhere] whitespace-normal"
      text={String(value)}
      label={String(value)}
    />
  ) : (
    "—"
  );

/** What one server has of the tunnel. */
function Side({
  side,
  role,
  onOpen,
}: {
  side: LinkSide;
  role: string;
  /** Opens this panel's own end on its page. */
  onOpen?: () => void;
}) {
  const t = useT();
  const { node, end } = side;
  return (
    <section className="link-side" data-missing={!end || undefined}>
      <header>
        <span className="gre-end-icon" aria-hidden>
          <Server />
        </span>
        <span className="min-w-0 flex-1">
          <strong className="truncate">
            <bdi>{node.name}</bdi>
          </strong>
          <small>{t(role)}</small>
        </span>
        {end ? (
          <Status value={end.status} />
        ) : (
          <Status value="linkNoEnd" tone="warn" />
        )}
      </header>
      <dl>
        <div>
          <dt>{t("linkUnit")}</dt>
          <dd>
            <bdi dir="ltr" className="font-mono">
              {side.service}
            </bdi>
          </dd>
        </div>
        {end && (
          <>
            <div>
              <dt>{t(end.bind ? "linkAddress" : "linkDials")}</dt>
              <dd>{copy(end.bind ?? end.remote)}</dd>
            </div>
            {end.mtu !== undefined && (
              <div>
                <dt>{t("mtu")}</dt>
                <dd>{end.mtu}</dd>
              </div>
            )}
            <div>
              <dt>{t("tunnelBoot")}</dt>
              <dd>{t(end.boot === "disabled" ? "off" : "on")}</dd>
            </div>
          </>
        )}
        <div>
          <dt>{t("hubVersion")}</dt>
          <dd>
            <bdi>{node.version ?? "—"}</bdi>
          </dd>
        </div>
      </dl>
      {onOpen && end && (
        <Button variant="outline" size="sm" onClick={onOpen}>
          <ArrowUpRight data-icon="inline-start" className="rtl:-scale-x-100" />
          {t("linkOpenHere")}
        </Button>
      )}
    </section>
  );
}

export function LinkDetails({
  row,
  busy,
  health,
  act,
  onMtu,
  onStep,
  onClose,
}: {
  row: LinkRow;
  busy: boolean;
  health?: HealthView;
  act: LinkAct;
  /** Opens the edit with a measured MTU. */
  onMtu: (mtu: number) => void;
  /** Moves to the link before or after it in the list; absent at that end. */
  onStep: { previous?: () => void; next?: () => void };
  onClose: () => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { params, updateParams, navigate } = usePanelRoute();
  const { link } = row;
  const gre = isGRELink(link);
  const here = localEnd(link);
  const missing = missingSide(link);
  const facts = linkFacts(link);
  const probe = linkProbe(link);
  // The speed test runs between a joined server and this panel.
  const far =
    gre && here && !missing
      ? sidesOf(link).find((s) => !s.node.local && s.node.status === "online")
      : undefined;
  const detail = params.get("detail");
  const tab =
    detail === "ends" || (detail === "tests" && gre && here)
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
              <bdi>{link.name}</bdi>
            </DialogTitle>
            <DialogDescription className="flex min-w-0 items-center gap-1.5 text-xs">
              <EngineGlyph engine={link.engine} className="size-3.5" />
              <bdi>{engineName(link.engine)}</bdi> ·{" "}
              <bdi className="truncate">{linkKind(link, t)}</bdi>
            </DialogDescription>
          </div>
          {(onStep.previous || onStep.next) && (
            <div className="connection-panel-steps">
              {step("tunnelPrevious", <ChevronUp />, onStep.previous)}
              {step("tunnelNext", <ChevronDown />, onStep.next)}
            </div>
          )}
        </DialogHeader>
        <DialogBody className="connection-panel-body" key={link.id}>
          <div className="flex min-w-0 flex-col gap-3">
            <LinkRoute row={row} speed />
            <LinkNotes notes={row.notes} />
          </div>
          <Tabs
            value={tab}
            onValueChange={(next) =>
              updateParams({ detail: next === "summary" ? "" : next })
            }
            dir={locale === "fa" ? "rtl" : "ltr"}
            className="gap-5"
          >
            <TabsList layout="fill" aria-label={t("tunnelDetails")}>
              <TabsTrigger value="summary">
                {t("connectionOverview")}
              </TabsTrigger>
              <TabsTrigger value="ends">{t("linkEnds")}</TabsTrigger>
              {gre && here && (
                <TabsTrigger value="tests">{t("tunnelTests")}</TabsTrigger>
              )}
            </TabsList>
            <TabsContent value="summary">
              <div className="pulse">
                {here ? (
                  <>
                    <SpeedBlock id={here.id} navigate={navigate} />
                    <HealthBlock
                      id={here.id}
                      health={health}
                      navigate={navigate}
                    />
                    <UsageBlock id={here.id} navigate={navigate} />
                  </>
                ) : (
                  <p className="pulse-note">{t("linkElsewhere")}</p>
                )}
                <Facts
                  rows={
                    gre
                      ? [
                          ["linkInnerEntrance", copy(link.exit.end?.peer)],
                          ["linkInnerExit", copy(link.entrance.end?.peer)],
                          ["mtu", facts.mtu || "—"],
                          [
                            "linkFarPing",
                            probe?.ok && probe.rtt_ms !== undefined
                              ? milliseconds(probe.rtt_ms, locale)
                              : "—",
                          ],
                        ]
                      : [
                          ["pairPublicPort", usersPort(link) ?? "—"],
                          ["pairControlPort", facts.control || "—"],
                          ["protocol", t(facts.protocol)],
                          ["pairService", copy(facts.target)],
                        ]
                  }
                />
              </div>
            </TabsContent>
            <TabsContent value="ends">
              <div className="link-sides">
                <Side
                  side={link.entrance}
                  role="pairEntrance"
                  onOpen={
                    link.entrance.node.local
                      ? () => act("open", link)
                      : undefined
                  }
                />
                <Side
                  side={link.exit}
                  role="linkExit"
                  onOpen={
                    link.exit.node.local ? () => act("open", link) : undefined
                  }
                />
              </div>
            </TabsContent>
            {gre && here && (
              <TabsContent value="tests">
                <GreApplyMtu.Provider
                  value={busy ? undefined : async (_owner, mtu) => onMtu(mtu)}
                >
                  <div className="tunnel-tests">
                    <QualityTest owner={here.id} />
                    <MTUTest owner={here.id} />
                    {far && (
                      <section className="tunnel-tool">
                        <header>
                          <span className="text-sm font-medium">
                            {t("linkSpeed")}
                          </span>
                        </header>
                        <p className="text-xs leading-5 text-muted-foreground">
                          {t("speedHelp")}
                        </p>
                        <SpeedRun
                          node={far.node}
                          tunnel={{ id: far.service }}
                        />
                      </section>
                    )}
                  </div>
                </GreApplyMtu.Provider>
              </TabsContent>
            )}
          </Tabs>
        </DialogBody>
        <DialogFooter layout="summary">
          <Button variant="outline" onClick={() => act("another", link)}>
            {t("linkAnother")}
          </Button>
          <div className="connection-panel-actions">
            <Button disabled={busy} onClick={() => act("edit", link)}>
              {missing ? (
                <Wrench data-icon="inline-start" />
              ) : (
                <Pencil data-icon="inline-start" />
              )}
              {t(missing ? "linkComplete" : "linkEdit")}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
