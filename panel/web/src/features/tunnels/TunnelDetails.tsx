// One tunnel in a dialog (a bottom sheet on phones): its route, how it does,
// the tests a GRE tunnel has and what its other server needs. The arrows in
// the header walk through the list behind it.
import type { ReactNode } from "react";
import { useContext } from "react";
import {
  ChevronDown,
  ChevronUp,
  Code2,
  CopyPlus,
  Pencil,
  Stethoscope,
} from "lucide-react";
import { ActionButton } from "@/components/help";
import { EngineGlyph } from "@/components/shared";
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
import { GreApplyMtu } from "@/features/gre/context";
import { MTUTest, QualityTest } from "@/features/health/TunnelTools";
import type { HealthView } from "@/features/operations/types";
import type { Connection } from "@/lib/api";
import { focusContainer } from "@/lib/focus";
import { engineName } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { usePanelRoute } from "@/lib/use-panel-route";
import { isGRE, type TunnelNote, type TunnelRow } from "./model";
import type { TunnelCommand } from "./TunnelActions";
import { TunnelNotes } from "./TunnelNotes";
import { TunnelPulse } from "./TunnelPulse";
import { TunnelRoute } from "./TunnelRoute";

export function TunnelDetails({
  row,
  notes,
  health,
  connections,
  peer,
  act,
  run,
  onStep,
  onClose,
}: {
  row: TunnelRow;
  notes: TunnelNote[];
  health?: HealthView;
  connections: Connection[];
  /** What the other server needs. */
  peer: ReactNode;
  act: (command: TunnelCommand, resource: TunnelRow["resource"]) => void;
  run: (request: unknown) => Promise<void>;
  /** Moves to the tunnel before or after it in the list; absent at that end. */
  onStep: { previous?: () => void; next?: () => void };
  onClose: () => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { params, updateParams, navigate } = usePanelRoute();
  const r = row.resource;
  const gre = isGRE(r);
  const detail = params.get("detail");
  const tab =
    detail === "peer" || (detail === "tests" && gre) ? detail : "summary";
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
  async function applyMtu(_owner: string, mtu: number) {
    await run({
      action: "gre-update",
      gre: {
        id: Number(r.id.replace("gre-tun-", "")),
        remote: r.remote,
        bind: r.bind,
        mtu,
      },
    });
  }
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
              <bdi>{r.name}</bdi>
            </DialogTitle>
            <DialogDescription className="flex min-w-0 items-center gap-1.5 text-xs">
              <EngineGlyph engine={r.engine} className="size-3.5" />
              <bdi>{engineName(r.engine)}</bdi> ·{" "}
              <bdi className="truncate">{r.id}</bdi>
            </DialogDescription>
          </div>
          {(onStep.previous || onStep.next) && (
            <div className="connection-panel-steps">
              {step("tunnelPrevious", <ChevronUp />, onStep.previous)}
              {step("tunnelNext", <ChevronDown />, onStep.next)}
            </div>
          )}
        </DialogHeader>
        <DialogBody className="connection-panel-body" key={r.id}>
          <div className="flex min-w-0 flex-col gap-3">
            <TunnelRoute row={row} speed />
            <TunnelNotes notes={notes} />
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
              {gre && (
                <TabsTrigger value="tests">{t("tunnelTests")}</TabsTrigger>
              )}
              <TabsTrigger value="peer">{t("tunnelThere")}</TabsTrigger>
            </TabsList>
            <TabsContent value="summary">
              <TunnelPulse
                resource={r}
                health={health}
                connections={connections}
                navigate={navigate}
              />
            </TabsContent>
            {gre && (
              <TabsContent value="tests">
                <GreApplyMtu.Provider value={applyMtu}>
                  <div className="tunnel-tests">
                    <QualityTest owner={r.id} />
                    <MTUTest owner={r.id} />
                    <section className="tunnel-tool">
                      <header>
                        <span className="flex items-center gap-2 text-sm font-medium">
                          <Stethoscope className="size-4 text-muted-foreground" />
                          {t("diagTitle")}
                        </span>
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => act("diagnose", r)}
                        >
                          {t("diagOpen")}
                        </Button>
                      </header>
                    </section>
                  </div>
                </GreApplyMtu.Provider>
              </TabsContent>
            )}
            <TabsContent value="peer">{peer}</TabsContent>
          </Tabs>
        </DialogBody>
        <DialogFooter layout="summary">
          <Button variant="ghost" onClick={() => act("config", r)}>
            <Code2 data-icon="inline-start" />
            {t("viewConfig")}
          </Button>
          <div className="connection-panel-actions">
            {!gre && (
              <Button variant="outline" onClick={() => act("duplicate", r)}>
                <CopyPlus data-icon="inline-start" />
                {t("duplicate")}
              </Button>
            )}
            <Button onClick={() => act("edit", r)}>
              <Pencil data-icon="inline-start" />
              {t("edit")}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
