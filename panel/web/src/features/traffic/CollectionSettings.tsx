// Usage collection as four small questions: is it on, what is counted, how
// often and for how long, and what a GiB costs. Changes wait in the form; the
// Save bar shows only while there are some.
import { useContext, useState } from "react";
import { createPortal } from "react-dom";
import {
  Activity,
  Coins,
  Infinity as Everything,
  ListChecks,
  Loader2,
  Timer,
} from "lucide-react";
import { FormSection } from "@/components/FormSection";
import { HelpTip } from "@/components/help";
import { OptionCards } from "@/components/OptionCards";
import { Segmented } from "@/components/Segmented";
import { TextField } from "@/components/shared";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { groupItems } from "@/lib/connection-groups";
import { engineName, money, number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import type { TrafficResource } from "./resources";
import { usageCost } from "./usage-chart";
import type { useTraffic } from "./useTraffic";

const intervals = [30, 60, 300, 900] as const;
const retentions = ["0", "24", "168", "720"] as const;
const tib = 1024 ** 4;

export function CollectionSettings({
  resources,
  draft: d,
}: {
  resources: TrafficResource[];
  draft: ReturnType<typeof useTraffic>;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const [custom, setCustom] = useState(false);
  if (!d.metrics) return <Skeleton className="h-80 w-full rounded-xl" />;
  const preset = !custom && intervals.some((s) => s === d.interval);
  const price = Number(d.price);
  const groups = groupItems(resources, (r) => r.engine);
  const check = (ids: string[], on: boolean) =>
    d.setIDs((current) =>
      on
        ? [...new Set([...current, ...ids])]
        : current.filter((id) => !ids.includes(id)),
    );
  return (
    <form id="metrics-form" className="collection" onSubmit={d.save}>
      {d.protectionConflict && (
        <Alert>
          <AlertDescription>{t("autoPauseCollectionGuard")}</AlertDescription>
        </Alert>
      )}
      <label
        className="collection-power surface"
        data-on={d.enabled || undefined}
      >
        <span className="collection-power-icon" aria-hidden>
          <Activity />
        </span>
        <span className="min-w-0 flex-1">
          <strong>{t(d.enabled ? "collectionIsOn" : "collectionIsOff")}</strong>
          <small>
            {d.enabled
              ? t("collectionCounts").replace(
                  "{n}",
                  number(d.all ? resources.length : d.ids.length, locale),
                )
              : t("collectionOffMeans")}
          </small>
        </span>
        <Switch
          id="metrics-enabled"
          aria-label={t("collect")}
          checked={d.enabled}
          disabled={d.busy}
          onCheckedChange={d.setEnabled}
        />
      </label>

      <FormSection
        icon={<ListChecks />}
        title={t("collectionWhat")}
        description={t("collectionWhatHelp")}
      >
        <OptionCards
          name="track"
          label={t("collectionWhat")}
          value={d.all ? "all" : "some"}
          columns={2}
          disabled={d.busy}
          onChange={(v) => {
            d.setAll(v === "all");
            // Start from everything, so nothing stops being counted by surprise.
            if (v === "some" && !d.ids.length)
              d.setIDs(resources.map((r) => r.id));
          }}
          options={[
            {
              id: "all",
              icon: <Everything />,
              title: t("collectionAll"),
              help: t("collectionAllHelp"),
            },
            {
              id: "some",
              icon: <ListChecks />,
              title: t("collectionSome"),
              help: t("collectionSomeHelp"),
            },
          ]}
        />
        {!d.all && (
          <div className="collection-pick">
            {groups.map(({ group, items }) => {
              const ids = items.map((r) => r.id);
              const on = ids.filter((id) => d.ids.includes(id)).length;
              return (
                <fieldset key={group}>
                  <legend className="sr-only">{t(`group_${group}`)}</legend>
                  <label className="collection-pick-all">
                    <Checkbox
                      checked={
                        on === ids.length ? true : on ? "indeterminate" : false
                      }
                      disabled={d.busy}
                      onCheckedChange={(v) => check(ids, v === true)}
                    />
                    {t(`group_${group}`)}
                    <bdi dir="ltr" className="list-group-count">
                      {number(on, locale)} / {number(ids.length, locale)}
                    </bdi>
                  </label>
                  <div className="collection-pick-items">
                    {items.map((r) => (
                      <label key={r.id}>
                        <Checkbox
                          checked={d.ids.includes(r.id)}
                          disabled={d.busy}
                          onCheckedChange={(v) => check([r.id], v === true)}
                        />
                        <span className="min-w-0">
                          <bdi className="block truncate font-medium">
                            {r.name}
                          </bdi>
                          <small>
                            <bdi>{engineName(r.engine)}</bdi>
                            {r.port && (
                              <>
                                {" · "}
                                <bdi dir="ltr">{r.port}</bdi>
                              </>
                            )}
                          </small>
                        </span>
                      </label>
                    ))}
                  </div>
                </fieldset>
              );
            })}
            {!resources.length && (
              <p className="text-sm text-muted-foreground">
                {t("noTrackableResources")}
              </p>
            )}
            {d.enabled && !d.ids.length && resources.length > 0 && (
              <p role="status" className="collection-warn">
                {t("selectResourceFirst")}
              </p>
            )}
          </div>
        )}
      </FormSection>

      <FormSection
        icon={<Timer />}
        title={t("collectionWhen")}
        description={t("collectionWhenHelp")}
      >
        <div className="collection-field">
          <h4>
            {t("collectionEvery")}
            <HelpTip>{t("intervalHelp")}</HelpTip>
          </h4>
          <Segmented
            className="max-sm:w-full max-sm:[&>button]:flex-1 max-sm:[&>button]:justify-center max-sm:[&>button]:px-2"
            label={t("collectionEvery")}
            value={preset ? String(d.interval) : "custom"}
            onChange={(v) => {
              setCustom(v === "custom");
              if (v !== "custom") d.setSampleInterval(Number(v));
            }}
            options={[
              ...intervals.map((s) => ({
                value: String(s),
                label: t(s < 60 ? "secondsShort" : "minutesShort").replace(
                  "{n}",
                  number(s < 60 ? s : s / 60, locale),
                ),
              })),
              { value: "custom", label: t("collectionCustom") },
            ]}
          />
          {!preset && (
            <div className="max-w-64">
              <TextField
                id="metrics-interval"
                label={t("interval")}
                description={t("collectionIntervalRange")}
                type="number"
                min={15}
                max={3600}
                value={d.interval}
                disabled={d.busy}
                onChange={(e) => d.setSampleInterval(Number(e.target.value))}
                required
              />
            </div>
          )}
        </div>
        <div className="collection-field">
          <h4>{t("retention")}</h4>
          <OptionCards
            name="retention"
            label={t("retention")}
            value={retentions.find((v) => v === String(d.retention))}
            columns={4}
            disabled={d.busy}
            onChange={(v) => d.setRetention(Number(v))}
            options={retentions.map((v) => ({
              id: v,
              title: t(`retention_${v}`),
              help: t(`retentionHelp_${v}`),
              tags:
                v === "720"
                  ? [
                      {
                        text: t("mtuPreset_recommended"),
                        tone: "recommended" as const,
                      },
                    ]
                  : undefined,
            }))}
          />
        </div>
      </FormSection>

      <FormSection
        icon={<Coins />}
        title={t("collectionPrice")}
        description={t("priceHelp")}
      >
        <div className="grid gap-4 sm:grid-cols-2">
          <TextField
            id="traffic-price"
            label={t("pricePerGiB")}
            optional
            type="number"
            inputMode="decimal"
            min={0}
            step="any"
            value={d.price}
            disabled={d.busy}
            onChange={(e) => d.setPrice(e.target.value)}
          />
          <TextField
            id="traffic-currency"
            label={t("currency")}
            optional
            maxLength={12}
            placeholder={t("currencyPlaceholder")}
            value={d.currency}
            disabled={d.busy}
            onChange={(e) => d.setCurrency(e.target.value)}
          />
        </div>
        {price > 0 && (
          <p className="text-xs text-muted-foreground">
            {t("collectionPriceExample").replace(
              "{cost}",
              money(usageCost(tib, price), d.currency.trim(), locale),
            )}
          </p>
        )}
      </FormSection>

      {d.dirty &&
        createPortal(
          <div
            className="selection-bar reorder-actions"
            role="toolbar"
            aria-label={t("collectionSettings")}
          >
            <span
              className="selection-count max-sm:px-1 max-sm:text-xs"
              aria-live="polite"
            >
              {t("collectionUnsaved")}
            </span>
            <Button
              type="button"
              size="sm"
              variant="ghost"
              disabled={d.busy}
              onClick={() => {
                setCustom(false);
                d.discard();
              }}
            >
              {t("discard")}
            </Button>
            <Button
              type="submit"
              form="metrics-form"
              size="sm"
              disabled={d.busy || d.invalid}
            >
              {d.busy && (
                <Loader2 className="animate-spin" data-icon="inline-start" />
              )}
              {t("save")}
            </Button>
          </div>,
          document.body,
        )}
    </form>
  );
}
