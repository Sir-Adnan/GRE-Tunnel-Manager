import { lazy, Suspense, useContext, useState } from "react";
import {
  Activity,
  CircleAlert,
  FileChartColumn,
  HeartPulse,
  ListChecks,
  Server,
  Settings2,
} from "lucide-react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { PageTitle } from "@/components/shared";
import type { Inventory } from "@/lib/api";
import { LocaleContext, useT } from "@/lib/i18n";
import { applyOrder, inventoryIds } from "@/lib/order-list";
import { usePanelRoute } from "@/lib/use-panel-route";
import { healthCadence, useHealthView } from "@/features/operations/hooks";
import { RefreshMenu } from "@/components/RefreshMenu";
import type { HealthSettings } from "@/features/operations/types";
import { HealthSettingsDialog } from "./health/HealthSettingsDialog";
import { ConntrackInstall } from "./health/ConntrackInstall";
import { OutageList } from "./health/OutageList";
import { StatusList } from "./health/StatusList";
import { GreApplyMtu } from "@/features/gre/context";
import { farSideChecks } from "./health/farSide";
import { useLoaded } from "@/features/operations/hooks";
import type { Listing } from "@/features/nodes/types";
import { ServerPressure } from "./health/ServerPressure";
import { WeeklyReport } from "./health/WeeklyReport";
import { HealthHero } from "./health/HealthHero";
import { ProblemCards } from "./health/ProblemCards";
import { useConnectionTone } from "./connections/use-connection-tone";
import { connectionBadges } from "./check/badges";

const Insights = lazy(() => import("./health/insights/Insights"));
const tabs = ["status", "insights", "outages", "report", "server"] as const;

/** Destination endpoints by forward, for failover and flow labels. */
function endpointsOf(inventory: Inventory): Record<string, string[]> {
  return Object.fromEntries(
    inventory.connections.map((c) => [
      c.id,
      (c.resolved ?? c.targets).map((x) =>
        x.ip.includes(":") ? `[${x.ip}]:${x.port}` : `${x.ip}:${x.port}`,
      ),
    ]),
  );
}

export function Health({
  inventory,
  run,
}: {
  inventory: Inventory;
  run: (request: unknown) => Promise<void>;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const { params, updateParams } = usePanelRoute();
  const { value: view, error, reload } = useHealthView();
  // ?settings=1 (from a connection or GRE form) opens the settings at once.
  const [settingsOpen, setSettingsOpenState] = useState(
    () => params.get("settings") === "1",
  );
  const setSettingsOpen = (open: boolean) => {
    setSettingsOpenState(open);
    if (!open && params.get("settings")) updateParams({ settings: "" });
  };
  function openPortSettings() {
    setSettingsOpen(true);
    requestAnimationFrame(() => document.getElementById("watch-snat")?.focus());
  }
  const [busy, setBusy] = useState(false);
  const tab = tabs.find((x) => x === params.get("tab")) ?? "status";
  // Nodes report what they see from the far end of shared GRE tunnels, and
  // whether a server that does not answer here is online at all.
  const { value: nodes } = useLoaded<Listing>("nodes", (v) =>
    v?.enabled ? 60 : 0,
  );
  // In the order people gave the lists, as on every other page.
  const owners = applyOrder(
    view?.owners ?? [],
    inventoryIds(inventory),
    (o) => o.owner,
  );
  const farSide = farSideChecks(nodes, [
    ...(inventory.host.addresses ?? []),
    ...(inventory.host.public_ip ? [inventory.host.public_ip] : []),
  ]);
  const { firewall } = useConnectionTone(view);
  const blocked = new Set(
    inventory.connections
      .filter((c) =>
        connectionBadges(c, firewall).some((b) => b.tone === "problem"),
      )
      .map((c) => c.id),
  );
  // ?focus=<id> (from the dashboard) opens that path's row.
  const [focus, setFocus] = useState(() => params.get("focus") ?? undefined);
  async function configure(
    settings: HealthSettings,
    revision = view?.revision,
  ) {
    if (!view) return;
    await run({
      action: "health-configure",
      health: { settings, revision },
    });
    await reload();
  }
  function toggle(enabled: boolean) {
    if (!view) return;
    setBusy(true);
    configure({ ...view.settings, enabled })
      .catch(() => undefined)
      .finally(() => setBusy(false));
  }
  const enabled = Boolean(view?.settings.enabled);
  // A tested MTU keeps the tunnel's IPs; only the MTU changes (live, no restart).
  async function applyMtu(owner: string, mtu: number) {
    const tunnel = inventory.resources.find((r) => r.id === owner);
    if (!tunnel?.remote || !tunnel.bind) return;
    await run({
      action: "gre-update",
      gre: {
        id: Number(owner.replace("gre-tun-", "")),
        remote: tunnel.remote,
        bind: tunnel.bind,
        mtu,
      },
    });
  }
  return (
    <GreApplyMtu.Provider value={applyMtu}>
      <div className="page-stack">
        <PageTitle
          title={t("health")}
          description={t("healthIntro")}
          action={
            view && (
              <div className="health-tools">
                <RefreshMenu
                  className="h-8"
                  rows={[
                    {
                      scope: "health",
                      auto: healthCadence(view),
                      idle: !enabled,
                    },
                  ]}
                />
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setSettingsOpen(true)}
                >
                  <Settings2 data-icon="inline-start" />
                  {t("settings")}
                </Button>
                <label className="module-switch">
                  <Switch
                    checked={enabled}
                    disabled={busy}
                    onCheckedChange={toggle}
                  />
                  <span>{t("healthMonitoring")}</span>
                </label>
              </div>
            )
          }
        />
        {error && (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
        {view?.conntrack_cli === false &&
          (tab === "server" ||
            !enabled ||
            view.settings.failover.length > 0) && (
            <ConntrackInstall
              install={async () => {
                await run({ action: "install", components: ["conntrack"] });
                await reload();
              }}
            />
          )}
        {!view ? (
          <Skeleton className="h-80 w-full" />
        ) : !enabled && !view.owners.length ? (
          <Empty className="min-h-72 rounded-xl border bg-card">
            <EmptyHeader>
              <EmptyMedia variant="icon">
                <HeartPulse />
              </EmptyMedia>
              <EmptyTitle>{t("healthOffTitle")}</EmptyTitle>
              <EmptyDescription>{t("healthOffBody")}</EmptyDescription>
            </EmptyHeader>
            <EmptyContent>
              <Button disabled={busy} onClick={() => toggle(true)}>
                {t("healthTurnOn")}
              </Button>
            </EmptyContent>
          </Empty>
        ) : (
          <>
            {!enabled && (
              <Alert>
                <CircleAlert />
                <AlertDescription>{t("healthOffBody")}</AlertDescription>
              </Alert>
            )}
            <HealthHero view={view} blocked={blocked} />
            <Tabs
              value={tab}
              onValueChange={(value) =>
                updateParams({ tab: value === "status" ? "" : value })
              }
              dir={locale === "fa" ? "rtl" : "ltr"}
              className="gap-5"
            >
              <TabsList layout="fill">
                <TabsTrigger value="status">
                  <ListChecks />
                  {t("healthStatusTab")}
                </TabsTrigger>
                <TabsTrigger value="insights">
                  <Activity />
                  {t("pulseTab")}
                </TabsTrigger>
                <TabsTrigger value="outages">
                  <CircleAlert />
                  {t("healthOutagesTab")}
                  {view.summary.open_outages > 0 && (
                    <span className="tab-count is-alert max-sm:sr-only">
                      <bdi dir="ltr">{view.summary.open_outages}</bdi>
                    </span>
                  )}
                </TabsTrigger>
                <TabsTrigger value="report">
                  <FileChartColumn />
                  {t("healthReportTab")}
                </TabsTrigger>
                <TabsTrigger value="server">
                  <Server />
                  {t("healthServerTab")}
                </TabsTrigger>
              </TabsList>
              <TabsContent value="status">
                {view.owners.length === 0 ? (
                  <p className="rounded-lg border border-dashed p-6 text-center text-sm text-muted-foreground">
                    {enabled ? t("healthNoTargets") : t("healthWaiting")}
                  </p>
                ) : (
                  <div className="flex flex-col gap-6">
                    {enabled && (
                      <ProblemCards
                        owners={owners}
                        context={{
                          owners,
                          connections: inventory.connections,
                          resources: inventory.resources,
                          components: inventory.components,
                          nodes: nodes?.nodes,
                          blocked,
                        }}
                        line={view.line}
                        host={view.host}
                        time={view.time}
                        onShow={setFocus}
                      />
                    )}
                    <StatusList
                      open={focus}
                      onOpen={setFocus}
                      inventory={inventory}
                      owners={owners}
                      time={view.time}
                      timezone={view.timezone}
                      failover={view.failover ?? {}}
                      endpoints={endpointsOf(inventory)}
                      farSide={farSide}
                    />
                  </div>
                )}
              </TabsContent>
              <TabsContent value="insights">
                <Suspense fallback={<Skeleton className="h-72" />}>
                  <Insights
                    view={view}
                    connections={inventory.connections}
                    configure={openPortSettings}
                  />
                </Suspense>
              </TabsContent>
              <TabsContent value="outages">
                <OutageList
                  outages={view.outages}
                  time={view.time}
                  timezone={view.timezone}
                />
              </TabsContent>
              <TabsContent value="report">
                <WeeklyReport />
              </TabsContent>
              <TabsContent value="server">
                <ServerPressure host={view.host} line={view.line} />
              </TabsContent>
            </Tabs>
          </>
        )}
        {view && settingsOpen && (
          <HealthSettingsDialog
            revision={view.revision}
            open={settingsOpen}
            onOpenChange={setSettingsOpen}
            settings={view.settings}
            resources={inventory.resources}
            connections={inventory.connections}
            save={configure}
          />
        )}
      </div>
    </GreApplyMtu.Provider>
  );
}
