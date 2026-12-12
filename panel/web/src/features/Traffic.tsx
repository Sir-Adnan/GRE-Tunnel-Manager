import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs";
import { TrafficWorkspace } from "./traffic/TrafficWorkspace";
import { Settings2 } from "lucide-react";
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Field,
  FieldContent,
  FieldGroup,
  FieldLabel,
  FieldSet,
  FieldLegend,
} from "@/components/ui/field";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Skeleton } from "@/components/ui/skeleton";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { PageTitle, TextField, Choice } from "@/components/shared";
import { RefreshMenu } from "@/components/RefreshMenu";
import { HelpTip } from "@/components/help";
import type { Inventory } from "@/lib/api";
import { engineName } from "@/lib/format";
import { useContext, useMemo, useState } from "react";
import { LocaleContext, useT } from "@/lib/i18n";
import { usePanelRoute } from "@/lib/use-panel-route";
import { useTraffic } from "./traffic/useTraffic";
import { LiveTrafficProvider } from "./traffic/live";
import { CollectionOff, LiveOverview } from "./traffic/TrafficOverview";
import { UsageChart } from "./traffic/UsageChart";
import { QuotaOutlook } from "./traffic/QuotaOutlook";
import { CustomersView } from "./traffic/CustomersView";
import { useUsage } from "./traffic/use-usage";
import { usageRanges, type UsageRange } from "./traffic/usage-chart";
import { trafficResources } from "./traffic/resources";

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
  const {
    enableAll,
    keepRecord,
    metrics,
    enabled,
    setEnabled,
    interval,
    setSampleInterval,
    retention,
    setRetention,
    price,
    setPrice,
    currency,
    setCurrency,
    ids,
    setIDs,
    all,
    setAll,
    error,
    busy,
    loading,
    dirty,
    invalid,
    protectionConflict,
    collectEvery,
    refresh,
    save,
  } = useTraffic(run, inventory);
  const resources = useMemo(() => trafficResources(inventory), [inventory]);
  const asked = params.get("range") as UsageRange;
  const range = usageRanges.includes(asked) ? asked : "day";
  const setRange = (next: UsageRange) =>
    updateParams({ range: next === "day" ? "" : next });
  const [focus, setFocus] = useState("");
  const collecting = Boolean(metrics?.settings.enabled);
  const usage = useUsage(range, {
    enabled:
      collecting &&
      Boolean(metrics?.settings.retention_hours) &&
      ["usage", "customers"].includes(section),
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
              {dirty ? " *" : ""}
            </TabsTrigger>
          </TabsList>
          {section !== "collection" && (
            <TabsContent value={section} className="flex flex-col gap-5">
              {!metrics ? (
                <Skeleton className="h-80 w-full rounded-xl" />
              ) : section !== "details" && !collecting ? (
                <CollectionOff busy={busy} onEnable={() => void enableAll()} />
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
                section === "usage" && (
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
                      onKeepRecord={() => void keepRecord()}
                    />
                    <QuotaOutlook
                      metrics={metrics}
                      resources={resources}
                      onDetails={openDetails}
                    />
                  </>
                )
              )}
              {section !== "customers" && (
                <TrafficWorkspace
                  inventory={inventory}
                  view={section === "details" ? "details" : "list"}
                  only={
                    section === "usage" && resources.some((r) => r.id === focus)
                      ? focus
                      : ""
                  }
                  onDetails={() => setSection("details")}
                  metrics={metrics}
                  busy={busy}
                  refresh={refresh}
                  run={run}
                />
              )}
            </TabsContent>
          )}
          <TabsContent value="collection">
            {protectionConflict && (
              <Alert>
                <AlertDescription>
                  {t("autoPauseCollectionGuard")}
                </AlertDescription>
              </Alert>
            )}{" "}
            <Card>
              <CardHeader>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <CardTitle className="flex items-center gap-2">
                    <Settings2 className="size-4" />
                    {t("collectionSettings")}
                  </CardTitle>
                  <Badge variant="outline">
                    {t(
                      metrics?.settings.enabled
                        ? "collecting"
                        : "collectionPaused",
                    )}
                  </Badge>
                </div>
                <CardDescription>{t("collectionSummary")}</CardDescription>
              </CardHeader>
              <CardContent>
                <form id="metrics-form" onSubmit={save}>
                  <FieldGroup>
                    <div className="grid gap-6 md:grid-cols-2">
                      <FieldGroup>
                        <Field orientation="horizontal">
                          <FieldContent>
                            <div className="flex items-center gap-1">
                              <FieldLabel htmlFor="metrics-enabled">
                                {t("collect")}
                              </FieldLabel>
                              <HelpTip>{t("collectHelp")}</HelpTip>
                            </div>
                            <p
                              className="text-xs leading-6 text-muted-foreground"
                              role="status"
                            >
                              {t(
                                enabled
                                  ? "collectionOnDraft"
                                  : "collectionOffDraft",
                              )}
                            </p>
                          </FieldContent>
                          <Switch
                            id="metrics-enabled"
                            checked={enabled}
                            disabled={!metrics || busy}
                            onCheckedChange={setEnabled}
                          />
                        </Field>
                        <Field orientation="horizontal">
                          <FieldLabel htmlFor="track-all">
                            {t("trackAll")}
                          </FieldLabel>
                          <Switch
                            id="track-all"
                            checked={all}
                            disabled={!metrics || busy}
                            onCheckedChange={setAll}
                          />
                        </Field>
                      </FieldGroup>
                      <TextField
                        id="metrics-interval"
                        label={t("interval")}
                        help={t("intervalHelp")}
                        type="number"
                        min={15}
                        max={3600}
                        value={interval}
                        disabled={!metrics || busy}
                        onChange={(event) =>
                          setSampleInterval(Number(event.target.value))
                        }
                        required
                      />
                    </div>
                    <Choice
                      id="traffic-retention"
                      label={t("retention")}
                      value={String(retention)}
                      onChange={(v) => setRetention(Number(v))}
                      choices={[
                        { value: "0", label: t("historyOff") },
                        { value: "24", label: t("historyDay") },
                        { value: "168", label: t("historyWeek") },
                        { value: "720", label: t("historyMonth") },
                      ]}
                    />
                    <div className="grid gap-6 sm:grid-cols-2">
                      <TextField
                        id="traffic-price"
                        label={t("pricePerGiB")}
                        help={t("priceHelp")}
                        optional
                        type="number"
                        inputMode="decimal"
                        min={0}
                        step="any"
                        value={price}
                        disabled={!metrics || busy}
                        onChange={(event) => setPrice(event.target.value)}
                      />
                      <TextField
                        id="traffic-currency"
                        label={t("currency")}
                        optional
                        maxLength={12}
                        placeholder={t("currencyPlaceholder")}
                        value={currency}
                        disabled={!metrics || busy}
                        onChange={(event) => setCurrency(event.target.value)}
                      />
                    </div>
                    {!all && (
                      <FieldSet>
                        <FieldLegend>{t("trackedResources")}</FieldLegend>
                        <div className="card-grid [--card-min:15rem]">
                          {resources.map((r) => (
                            <Field
                              className="rounded-lg border p-3"
                              orientation="horizontal"
                              key={r.id}
                            >
                              <Checkbox
                                id={`metric-${r.id}`}
                                checked={ids.includes(r.id)}
                                disabled={busy}
                                onCheckedChange={(checked) =>
                                  setIDs((current) =>
                                    checked === true
                                      ? [...new Set([...current, r.id])]
                                      : current.filter((id) => id !== r.id),
                                  )
                                }
                              />
                              <FieldLabel
                                className="min-w-0 flex-1"
                                htmlFor={`metric-${r.id}`}
                              >
                                <span className="flex min-w-0 flex-col gap-1">
                                  <span className="truncate">{r.name}</span>
                                  <span className="text-xs text-muted-foreground">
                                    <bdi>{engineName(r.engine)}</bdi>
                                  </span>
                                </span>
                              </FieldLabel>
                            </Field>
                          ))}
                        </div>
                        {!resources.length && (
                          <p className="text-sm text-muted-foreground">
                            {t("noTrackableResources")}
                          </p>
                        )}
                        {enabled && !ids.length && (
                          <p
                            role="status"
                            className="text-sm text-muted-foreground"
                          >
                            {t("selectResourceFirst")}
                          </p>
                        )}
                      </FieldSet>
                    )}
                  </FieldGroup>
                </form>
              </CardContent>
              <CardFooter className="flex flex-wrap justify-between gap-3">
                <p className="text-xs text-muted-foreground" role="status">
                  {t(dirty ? "unsavedChanges" : "settingsApplied")}
                </p>
                <Button
                  type="submit"
                  form="metrics-form"
                  disabled={!metrics || busy || invalid || !dirty}
                >
                  {t(busy ? "working" : "save")}
                </Button>
              </CardFooter>
            </Card>
          </TabsContent>
        </Tabs>
      </div>
    </LiveTrafficProvider>
  );
}
