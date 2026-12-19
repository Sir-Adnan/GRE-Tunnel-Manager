// One connection in a dialog (a bottom sheet on phones); the arrows in its
// header walk through the list behind it.
import { policyLabel } from "./nft-policy";
import { MaintenanceLabel } from "./MaintenanceLabel";
import { lazy, Suspense, useContext } from "react";
import { ChevronDown, ChevronUp, Code2, CopyPlus, Pencil } from "lucide-react";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { ActionButton, HelpTip } from "@/components/help";
import { EngineGlyph } from "@/components/shared";
import { CopyButton } from "@/components/CopyButton";
import { focusContainer } from "@/lib/focus";
import { LocaleContext, useT } from "@/lib/i18n";
import { engineName } from "@/lib/format";
import { endpoint } from "@/lib/api";
import type { Connection } from "@/lib/api";
import type { Tone } from "@/lib/connection-tone";
import { usePanelRoute } from "@/lib/use-panel-route";
import type { FirewallStatus } from "@/features/firewall/model";
import type { HealthView } from "@/features/operations/types";
import { ScenarioPanel } from "./pool/ScenarioPanel";
import { ConnectionPulse } from "./ConnectionPulse";
import { RouteLine } from "./RouteLine";
import { StatusChip } from "./StatusChip";

// Keep destination diagnostics and the live packet path off the initial page.
const PoolView = lazy(() => import("./pool/PoolView"));
const PortPressure = lazy(() =>
  import("../health/PortPressure").then(({ PortPressure }) => ({
    default: PortPressure,
  })),
);

const ConnectionCheck = lazy(() =>
  import("@/features/check/ConnectionCheck").then((m) => ({
    default: m.ConnectionCheck,
  })),
);

export function ConnectionDetails({
  row,
  tone,
  health,
  firewall,
  onClose,
  onEdit,
  onDuplicate,
  onConfig,
  onStep,
  hostname,
  run,
}: {
  row: Connection;
  tone: Tone;
  health?: HealthView;
  firewall?: FirewallStatus;
  hostname: string;
  run?: (request: unknown) => Promise<void>;
  onClose: () => void;
  onEdit: () => void;
  onDuplicate?: () => void;
  onConfig: () => void;
  /** Moves to the connection before (-1) or after (1) it in the list; absent at that end. */
  onStep: { previous?: () => void; next?: () => void };
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { params, updateParams, navigate } = usePanelRoute();
  const detail = params.get("detail");
  const tab =
    detail === "destinations" || detail === "check" ? detail : "summary";
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent
        closeLabel={t("close")}
        className="dialog-steady sm:max-w-3xl"
        onOpenAutoFocus={focusContainer}
      >
        <DialogHeader className="connection-panel-head">
          <StatusChip tone={tone} />
          <div className="min-w-0 flex-1">
            <DialogTitle className="truncate">
              <bdi>{row.name}</bdi>
            </DialogTitle>
            <DialogDescription className="flex items-center gap-1.5 text-xs">
              <EngineGlyph engine={row.engine} className="size-3.5" />
              <bdi>{engineName(row.engine)}</bdi> · <bdi>{row.id}</bdi>
            </DialogDescription>
          </div>
          {(onStep.previous || onStep.next) && (
            <div className="connection-panel-steps">
              <ActionButton
                variant="ghost"
                size="icon-sm"
                label={t("previousConnection")}
                disabled={!onStep.previous}
                onClick={onStep.previous}
              >
                <ChevronUp />
              </ActionButton>
              <ActionButton
                variant="ghost"
                size="icon-sm"
                label={t("nextConnection")}
                disabled={!onStep.next}
                onClick={onStep.next}
              >
                <ChevronDown />
              </ActionButton>
            </div>
          )}
        </DialogHeader>
        <DialogBody className="connection-panel-body" key={row.id}>
          {row.destination_group && (
            <p className="text-xs text-muted-foreground">
              {t("dgTitle")} ·{" "}
              <bdi className="font-medium text-foreground">
                {row.destination_group}
              </bdi>
            </p>
          )}
          <RouteLine connection={row} tone={tone} health={health} speed full />
          <Tabs
            value={tab}
            onValueChange={(detail) => updateParams({ detail, saved: "" })}
            dir={locale === "fa" ? "rtl" : "ltr"}
            className="gap-5"
          >
            <TabsList layout="fill" aria-label={t("connectionDetails")}>
              <TabsTrigger value="summary">
                {t("connectionOverview")}
              </TabsTrigger>
              <TabsTrigger value="check">{t("chkTab")}</TabsTrigger>
              <TabsTrigger value="destinations">
                {t("destinations")} ({row.targets.length})
              </TabsTrigger>
            </TabsList>
            <TabsContent value="summary">
              <ConnectionPulse
                row={row}
                tone={tone}
                health={health}
                firewall={firewall}
                navigate={navigate}
              />
            </TabsContent>
            <TabsContent value="check">
              <Suspense fallback={<Skeleton className="h-40 w-full" />}>
                <ConnectionCheck
                  connection={row}
                  hostname={hostname}
                  saved={params.get("saved") === "1"}
                  run={run}
                />
              </Suspense>
            </TabsContent>
            <TabsContent value="destinations" className="grid min-w-0 gap-4">
              <ScenarioPanel
                key={row.id + row.revision}
                row={row}
                health={health}
              />
              <Suspense fallback={<Skeleton className="h-24 w-full" />}>
                {row.enabled && row.engine === "nftables" && (
                  <PoolView
                    key={row.id + row.revision}
                    row={row}
                    health={health}
                    run={run}
                  />
                )}
                {row.enabled &&
                  row.snat === "masquerade" &&
                  ["nftables", "iptables"].includes(row.engine) && (
                    <PortPressure key={row.id + row.revision} row={row} />
                  )}
              </Suspense>
              {(!row.enabled ||
                row.engine !== "nftables" ||
                !!row.resolved?.length) && (
                <div>
                  <div className="mb-3 flex items-center gap-1 text-sm">
                    <span>{policyLabel(row, t)}</span>
                    <HelpTip>{t("weightHelp")}</HelpTip>
                  </div>
                  <ul className="divide-y divide-border">
                    {row.targets.map((target, i) => (
                      <li
                        key={i}
                        className="flex flex-wrap items-center justify-between gap-2 py-3"
                      >
                        <CopyButton
                          variant="ghost"
                          className="h-auto max-w-full min-w-0 text-start [overflow-wrap:anywhere] whitespace-normal"
                          dir="ltr"
                          text={endpoint(target.ip, target.port)}
                          label={endpoint(target.ip, target.port)}
                        />
                        <span className="text-xs text-muted-foreground">
                          <MaintenanceLabel target={target} separator />
                          {t("weight")}: <bdi>{target.weight}</bdi>
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </TabsContent>
          </Tabs>
        </DialogBody>
        <DialogFooter layout="summary">
          <Button variant="ghost" onClick={onConfig}>
            <Code2 data-icon="inline-start" />
            {t("viewConfig")}
          </Button>
          <div className="connection-panel-actions">
            {onDuplicate && (
              <Button variant="outline" onClick={onDuplicate}>
                <CopyPlus data-icon="inline-start" />
                {t("duplicate")}
              </Button>
            )}
            <Button onClick={onEdit}>
              <Pencil data-icon="inline-start" />
              {t("edit")}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
