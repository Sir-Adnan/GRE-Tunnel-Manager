// The Traffic page's main card: what moved in a period, who moved it and how
// that compares with the period before. Choosing a connection in the legend
// shows it alone here and in the list under the card.
import { useContext, useMemo, useState } from "react";
import {
  ChartColumn,
  History,
  Loader2,
  Table2,
  TrendingDown,
  TrendingUp,
  X,
  Zap,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Segmented } from "@/components/Segmented";
import { ActionButton } from "@/components/help";
import { AnimatedNumber } from "@/components/AnimatedNumber";
import type { Metrics, UsageView } from "@/lib/api";
import { LocaleContext, useT } from "@/lib/i18n";
import { money, number, trafficBytes } from "@/lib/format";
import {
  otherID,
  seriesSlots,
  usageChart,
  usageCost,
  usageRanges,
  usageTotals,
  type UsageRange,
} from "./usage-chart";
import { columnLabel, momentLabel } from "./usage-time";
import { UsagePlot } from "./UsagePlot";
import type { TrafficResource } from "./resources";

export function UsageChart({
  view,
  pending,
  range,
  onRange,
  focus,
  onFocus,
  resources,
  settings,
  busy,
  onKeepRecord,
}: {
  view?: UsageView;
  pending: boolean;
  range: UsageRange;
  onRange: (range: UsageRange) => void;
  focus: string;
  onFocus: (id: string) => void;
  resources: TrafficResource[];
  settings: Metrics["settings"];
  busy: boolean;
  onKeepRecord: () => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const [table, setTable] = useState(false);
  // Tunnel interfaces carry the bytes of the forwards over them: left out.
  const uncounted = useMemo(
    () => new Set(resources.filter((r) => r.engine === "gre").map((r) => r.id)),
    [resources],
  );
  const shown = useMemo(
    () => (view ? usageTotals(view, uncounted).map((r) => r.id) : []),
    [view, uncounted],
  );
  // A connection keeps its color while the page is open (see seriesSlots).
  const [slots, setSlots] = useState<Record<string, number>>({});
  const nextSlots = useMemo(() => seriesSlots(slots, shown), [slots, shown]);
  const ids = (map: object) => Object.keys(map).sort().join();
  if (shown.length && ids(nextSlots) !== ids(slots)) setSlots(nextSlots);
  const model = useMemo(
    () => view && usageChart(view, uncounted, nextSlots, focus || undefined),
    [view, uncounted, nextSlots, focus],
  );
  const nameOf = (id: string) =>
    id === otherID
      ? t("usageOther")
      : resources.find((r) => r.id === id)?.name || id;

  if (!settings.retention_hours)
    return (
      <section className="usage-chart-card surface">
        <div className="usage-no-record">
          <History aria-hidden />
          <p>{t("usageNoRecord")}</p>
          <Button size="sm" disabled={busy} onClick={onKeepRecord}>
            {busy && (
              <Loader2 data-icon="inline-start" className="animate-spin" />
            )}
            {t("usageKeepRecord")}
          </Button>
        </div>
      </section>
    );
  const price = settings.price ?? 0;
  const shownRange = (view?.range as UsageRange) ?? range;
  const period = t(`usagePrev_${shownRange}`);
  return (
    <section
      className="usage-chart-card surface"
      aria-label={t("usageChartTitle")}
    >
      <header className="usage-chart-head">
        <div className="usage-chart-total">
          <h2>
            {focus
              ? t("usageOnly").replace("{name}", nameOf(focus))
              : t("usageChartTitle")}
            {focus && (
              <button type="button" onClick={() => onFocus("")}>
                <X aria-hidden />
                {t("usageClearFocus")}
              </button>
            )}
          </h2>
          {model ? (
            <>
              <p className="usage-chart-figure">
                <AnimatedNumber
                  value={model.total}
                  format={(v) => trafficBytes(v, locale)}
                />
                {price > 0 && (
                  <span className="usage-chart-cost" title={t("priceHelp")}>
                    <span className="sr-only">{t("usageCost")}: </span>
                    <bdi>
                      {money(
                        usageCost(model.total, price),
                        settings.currency,
                        locale,
                      )}
                    </bdi>
                  </span>
                )}
              </p>
              <Change change={model.change} period={period} />
            </>
          ) : (
            <Skeleton className="h-14 w-40" />
          )}
        </div>
        <div className="usage-chart-tools">
          <Segmented
            label={t("usageRange")}
            value={range}
            onChange={(v) => onRange(v as UsageRange)}
            options={usageRanges.map((r) => ({
              value: r,
              label: t(`usageRange_${r}`),
            }))}
          />
          <ActionButton
            variant="outline"
            size="icon"
            label={t(table ? "usageShowChart" : "usageShowTable")}
            onClick={() => setTable((v) => !v)}
          >
            {table ? <ChartColumn /> : <Table2 />}
          </ActionButton>
        </div>
      </header>
      {!model || !view ? (
        <Skeleton className="h-64 w-full rounded-lg" />
      ) : !shown.length ? (
        <p className="usage-empty">{t("usageEmpty")}</p>
      ) : table ? (
        <UsageTable
          model={model}
          range={shownRange}
          step={view.step}
          nameOf={nameOf}
        />
      ) : (
        <UsagePlot
          model={model}
          range={shownRange}
          step={view.step}
          nameOf={nameOf}
          stale={pending}
        />
      )}
      {model && shown.length > 0 && (
        <ul className="usage-legend" aria-label={t("usageLegend")}>
          {model.series.map((s) => (
            <li key={s.id}>
              <button
                type="button"
                aria-pressed={focus === s.id}
                data-dim={(focus && focus !== s.id) || undefined}
                title={t("usageLegend")}
                onClick={() => onFocus(focus === s.id ? "" : s.id)}
              >
                <i data-series={s.slot} aria-hidden />
                <span className="usage-legend-name">{nameOf(s.id)}</span>
                <bdi dir="ltr">{trafficBytes(s.total, locale)}</bdi>
                <span className="usage-legend-share">
                  <bdi dir="ltr">{number(100 * s.share, locale)}%</bdi>
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
      {view?.spikes
        .filter((s) => !uncounted.has(s.id))
        .slice(0, 2)
        .map((s) => (
          <p className="usage-spike" key={s.id} role="status">
            <Zap aria-hidden />
            <span>
              {t("usageSpike")
                .replace("{name}", nameOf(s.id))
                .replace("{bytes}", trafficBytes(s.bytes, locale))
                .replace("{time}", momentLabel(s.time, locale))
                .replace("{usual}", trafficBytes(s.usual, locale))}
            </span>
          </p>
        ))}
    </section>
  );
}

function Change({ change, period }: { change?: number; period: string }) {
  const t = useT(),
    locale = useContext(LocaleContext);
  if (change === undefined)
    return (
      <p className="usage-change">
        {t("usageNotComparable").replace("{period}", period)}
      </p>
    );
  const percent = Math.round(Math.abs(change) * 100);
  const Icon = change > 0 ? TrendingUp : TrendingDown;
  return (
    <p className="usage-change">
      {percent > 0 && <Icon aria-hidden />}
      {t(percent === 0 ? "usageSame" : change > 0 ? "usageMore" : "usageLess")
        .replace("{p}", number(percent, locale))
        .replace("{period}", period)}
    </p>
  );
}

/** The same numbers as a table, for exact values and screen readers. */
function UsageTable({
  model,
  range,
  step,
  nameOf,
}: {
  model: NonNullable<ReturnType<typeof usageChart>>;
  range: UsageRange;
  step: number;
  nameOf: (id: string) => string;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  return (
    <div className="usage-table-scroll" tabIndex={0}>
      <table>
        <thead>
          <tr>
            <th scope="col">{t("usageTime")}</th>
            <th scope="col">{t("total")}</th>
            {model.series.map((s) => (
              <th scope="col" key={s.id}>
                {nameOf(s.id)}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {[...model.columns].reverse().map((c) => (
            <tr key={c.time}>
              <th scope="row">
                <bdi>{columnLabel(range, c.time, step, locale)}</bdi>
              </th>
              {[c.total, ...c.parts].map((v, i) => (
                <td key={i}>
                  <bdi dir="ltr">{v ? trafficBytes(v, locale) : "—"}</bdi>
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
