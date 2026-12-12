// One connection in a side panel (a bottom sheet on phones), so the list
// stays in view and the arrows walk through it.
import { lazy, Suspense, useContext } from "react";
import { ChevronDown, ChevronUp, Code2, CopyPlus, Pencil } from "lucide-react";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { ActionButton, HelpTip } from "@/components/help";
import { EngineGlyph } from "@/components/shared";
import { CopyButton } from "@/components/CopyButton";
import { useIsMobile } from "@/hooks/use-mobile";
import { focusContainer } from "@/lib/focus";
import { LocaleContext, useT } from "@/lib/i18n";
import { engineName } from "@/lib/format";
import { endpoint } from "@/lib/api";
import type { Connection } from "@/lib/api";
import type { Tone } from "@/lib/connection-tone";
import { usePanelRoute } from "@/lib/use-panel-route";
import type { FirewallStatus } from "@/features/firewall/model";
import type { HealthView } from "@/features/operations/types";
import { ConnectionPulse } from "./ConnectionPulse";
import { RouteLine } from "./RouteLine";
import { StatusChip } from "./StatusChip";

// Loaded when the Check tab opens (it polls the live packet path).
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
  const mobile = useIsMobile();
  const { params, updateParams, navigate } = usePanelRoute();
  const detail = params.get("detail");
  const tab =
    detail === "destinations" || detail === "check" ? detail : "summary";
  return (
    <Sheet open onOpenChange={(open) => !open && onClose()}>
      <SheetContent
        side={mobile ? "bottom" : locale === "fa" ? "left" : "right"}
        closeLabel={t("close")}
        className="gap-0 data-[side=bottom]:max-h-[92dvh] data-[side=bottom]:rounded-t-2xl data-[side=left]:w-full data-[side=left]:sm:max-w-[30rem] data-[side=right]:w-full data-[side=right]:sm:max-w-[30rem]"
        dir={locale === "fa" ? "rtl" : "ltr"}
        onOpenAutoFocus={focusContainer}
      >
        <SheetHeader className="flex-row items-center gap-3 border-b py-4 ps-5 pe-14">
          <StatusChip tone={tone} />
          <div className="min-w-0 flex-1">
            <SheetTitle className="truncate">
              <bdi>{row.name}</bdi>
            </SheetTitle>
            <SheetDescription className="flex items-center gap-1.5 text-xs">
              <EngineGlyph engine={row.engine} className="size-3.5" />
              <bdi>{engineName(row.engine)}</bdi> · <bdi>{row.id}</bdi>
            </SheetDescription>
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
        </SheetHeader>
        <div className="connection-panel-body" key={row.id}>
          <RouteLine connection={row} tone={tone} health={health} speed />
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
            <TabsContent value="destinations">
              <div className="mb-3 flex items-center gap-1 text-sm">
                <span>{t(row.strategy)}</span>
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
                      {t("weight")}: <bdi>{target.weight}</bdi>
                    </span>
                  </li>
                ))}
              </ul>
            </TabsContent>
          </Tabs>
        </div>
        <SheetFooter className="mt-0 flex-row flex-wrap border-t pb-[max(1rem,env(safe-area-inset-bottom))]">
          <Button onClick={onEdit}>
            <Pencil data-icon="inline-start" />
            {t("edit")}
          </Button>
          {onDuplicate && (
            <Button variant="outline" onClick={onDuplicate}>
              <CopyPlus data-icon="inline-start" />
              {t("duplicate")}
            </Button>
          )}
          <Button variant="ghost" className="ms-auto" onClick={onConfig}>
            <Code2 data-icon="inline-start" />
            {t("viewConfig")}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
