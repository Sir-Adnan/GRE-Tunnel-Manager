import { useContext, useMemo, useState } from "react";
import { RefreshMenu } from "@/components/RefreshMenu";
import { PageTitle } from "@/components/shared";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import type { Inventory } from "@/lib/api";
import { LocaleContext, useT } from "@/lib/i18n";
import { usePanelRoute } from "@/lib/use-panel-route";
import { CollectionSettings } from "./traffic/CollectionSettings";
import { CustomersView } from "./traffic/CustomersView";
import { LiveTrafficProvider } from "./traffic/live";
import { QuotaOutlook } from "./traffic/QuotaOutlook";
import { trafficResources } from "./traffic/resources";
import { CollectionOff, LiveOverview } from "./traffic/TrafficOverview";
import { usageRanges, type UsageRange } from "./traffic/usage-chart";
import { exportUsage } from "./traffic/usage-csv";
import { usageRows } from "./traffic/usage-row";
import { UsageChart } from "./traffic/UsageChart";
import { UsageDetails } from "./traffic/UsageDetails";
import { UsageList } from "./traffic/UsageList";
import { useTraffic } from "./traffic/useTraffic";
import { useUsage } from "./traffic/use-usage";

export function Traffic({
  inventory,
  run,
}: {
  inventory: Inventory;
  run: (request: unknown) => Promise<void>;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const { params, updateParams } = usePanelRoute();
  const section = ["customers", "details", "collection"].includes(
    params.get("tab") || "",
  )
    ? params.get("tab")!
    : "usage";
  const setSection = (tab: string) =>
    updateParams({ tab: tab === "usage" ? "" : tab });
  const draft = useTraffic(run, inventory);
  const { metrics, busy, loading, error, collectEvery, refresh } = draft;
  const resources = useMemo(() => trafficResources(inventory), [inventory]);
  const asked = params.get("range") as UsageRange;
  const range = usageRanges.includes(asked) ? asked : "day";
  const setRange = (next: UsageRange) =>
    updateParams({ range: next === "day" ? "" : next });
  const [focus, setFocus] = useState("");
  const rows = useMemo(
    () => usageRows(resources, metrics),
    [resources, metrics],
  );
  const collecting = Boolean(metrics?.settings.enabled);
  const usage = useUsage(range, {
    enabled:
      collecting &&
      Boolean(metrics?.settings.retention_hours) &&
      section !== "collection",
    seconds: collectEvery,
    version: String(metrics?.revision),
  });
  const openDetails = (id: string) =>
    updateParams({ tab: "details", resource: id });
  return (
    <LiveTrafficProvider
      enabled={section !== "collection"}
      uncounted={
        new Set(resources.filter((r) => r.engine === "gre").map((r) => r.id))
      }
    >
      <div className="page-stack">
        <PageTitle
          title={t("traffic")}
          description={t("trafficDesc")}
          action={
            <div className="flex flex-wrap items-center gap-3">
              <Badge variant="outline">
                {t(
                  metrics?.settings.enabled ? "collecting" : "collectionPaused",
                )}
              </Badge>
              <RefreshMenu
                rows={[
                  { scope: "live" },
                  {
                    scope: "usage",
                    auto: collectEvery,
                    idle: !metrics?.settings.enabled,
                  },
                ]}
                busy={loading || busy}
                onRefresh={refresh}
              />
            </div>
          }
        />
        {error && (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
        {usage.error && (
          <Alert variant="destructive">
            <AlertDescription>{usage.error}</AlertDescription>
          </Alert>
        )}
        {metrics?.error && (
          <Alert variant="destructive">
            <AlertDescription>{metrics.error}</AlertDescription>
          </Alert>
        )}
        <Tabs
          dir={locale === "fa" ? "rtl" : "ltr"}
          value={section}
          onValueChange={setSection}
          className="gap-5"
        >
          <TabsList layout="fill" aria-label={t("trafficSections")}>
            <TabsTrigger value="usage">{t("usageTab")}</TabsTrigger>
            <TabsTrigger value="customers">{t("customersTab")}</TabsTrigger>
            <TabsTrigger value="details">{t("usageDetails")}</TabsTrigger>
            <TabsTrigger value="collection">
              {t("collectionSettings")}
              {draft.dirty ? " *" : ""}
            </TabsTrigger>
          </TabsList>
          <TabsContent value={section} className="flex flex-col gap-5">
            {section === "collection" ? (
              <CollectionSettings resources={resources} draft={draft} />
            ) : !metrics ? (
              <Skeleton className="h-80 w-full rounded-xl" />
            ) : section === "details" ? (
              <UsageDetails
                rows={rows}
                chosen={params.get("resource") ?? ""}
                onChoose={(resource) => updateParams({ resource })}
                metrics={metrics}
                busy={busy}
                run={run}
                refresh={refresh}
                view={usage.view}
                pending={usage.pending}
                range={range}
                onRange={setRange}
                onKeepRecord={() => void draft.keepRecord()}
              />
            ) : !collecting && section === "customers" ? (
              <CollectionOff
                busy={busy}
                onEnable={() => void draft.enableAll()}
              />
            ) : section === "customers" ? (
              <CustomersView
                metrics={metrics}
                resources={resources}
                view={usage.view}
                range={range}
                onRange={setRange}
                onDetails={openDetails}
              />
            ) : (
              <>
                {collecting ? (
                  <>
                    <LiveOverview
                      resources={resources}
                      onDetails={openDetails}
                    />
                    <UsageChart
                      view={usage.view}
                      pending={usage.pending}
                      range={range}
                      onRange={setRange}
                      focus={focus}
                      onFocus={setFocus}
                      resources={resources}
                      settings={metrics.settings}
                      busy={busy}
                      onKeepRecord={() => void draft.keepRecord()}
                    />
                    <QuotaOutlook
                      metrics={metrics}
                      resources={resources}
                      onDetails={openDetails}
                    />
                  </>
                ) : (
                  <CollectionOff
                    busy={busy}
                    onEnable={() => void draft.enableAll()}
                  />
                )}
                <UsageList
                  rows={
                    rows.some((r) => r.id === focus)
                      ? rows.filter((r) => r.id === focus)
                      : rows
                  }
                  inventory={inventory}
                  metrics={metrics}
                  busy={busy}
                  run={run}
                  refresh={refresh}
                  onDetails={openDetails}
                  onExport={(shown) => exportUsage(shown, metrics)}
                />
              </>
            )}
          </TabsContent>
        </Tabs>
      </div>
    </LiveTrafficProvider>
  );
}
