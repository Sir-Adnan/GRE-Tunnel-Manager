// Details and history of one connection: what it moved this cycle and its
// quota, a chart of any period with the two directions, then its cycles.
import { useContext, useEffect, useState } from "react";
import { ArrowDown, ArrowUp, ChartColumn, Table2 } from "lucide-react";
import { AnimatedNumber } from "@/components/AnimatedNumber";
import { ActionButton, HelpTip } from "@/components/help";
import { Segmented } from "@/components/Segmented";
import { EngineGlyph } from "@/components/shared";
import { groupIcons } from "@/components/group-icons";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Skeleton } from "@/components/ui/skeleton";
import {
  api,
  type Metrics,
  type TrafficArchive,
  type UsageView,
} from "@/lib/api";
import { groupOf } from "@/lib/connection-groups";
import { engineName, money, number, trafficBytes } from "@/lib/format";
import { errorMessage, LocaleContext, useT } from "@/lib/i18n";
import { canAutoPause, cycleUsage } from "./accounting";
import { LiveRateBadge } from "./live";
import { QuotaStatus } from "./QuotaStatus";
import { TrafficActions } from "./TrafficActions";
import {
  usageCost,
  usageDirections,
  usageRanges,
  type UsageRange,
} from "./usage-chart";
import type { UsageRow } from "./usage-row";
import { momentLabel } from "./usage-time";
import { UsageChange, UsageNoRecord, UsageTable } from "./UsageChartParts";
import { UsageCycles } from "./UsageCycles";
import { UsagePicker } from "./UsagePicker";
import { UsagePlot } from "./UsagePlot";

type Shared = {
  metrics: Metrics;
  busy: boolean;
  run: (r: unknown) => Promise<void>;
  refresh: () => Promise<void>;
  view?: UsageView;
  pending: boolean;
  range: UsageRange;
  onRange: (range: UsageRange) => void;
  onKeepRecord: () => void;
};

export function UsageDetails({
  rows,
  chosen,
  onChoose,
  ...shared
}: Shared & {
  rows: UsageRow[];
  chosen: string;
  onChoose: (id: string) => void;
}) {
  const t = useT();
  const row = rows.find((r) => r.id === chosen) ?? rows[0];
  if (!row) return <p className="usage-empty">{t("noTrackableResources")}</p>;
  return (
    <div className="usage-details">
      <UsagePicker rows={rows} selected={row.id} onSelect={onChoose} />
      <Selected key={row.id} row={row} {...shared} />
    </div>
  );
}

function Selected({
  row,
  metrics,
  busy,
  run,
  refresh,
  view,
  pending,
  range,
  onRange,
  onKeepRecord,
}: Shared & { row: UsageRow }) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const [archive, setArchive] = useState<TrafficArchive>();
  const [error, setError] = useState("");
  const { counter, policy } = row;
  const { price = 0, currency } = metrics.settings;
  useEffect(() => {
    const request = new AbortController();
    api<TrafficArchive>(
      `metrics/history?id=${encodeURIComponent(row.id)}`,
      undefined,
      request.signal,
    )
      .then((value) => {
        setArchive(value);
        setError("");
      })
      .catch((e) => {
        if (!request.signal.aborted) setError(errorMessage(e));
      });
    return () => request.abort();
  }, [row.id, metrics.revision]);
  const used = counter ? cycleUsage(counter) : undefined;
  const total = used ? used.received + used.sent : 0;
  const group = groupOf(row.engine);
  const Icon = groupIcons[group];
  const start = counter?.cycle_start || metrics.since;
  const facts: [string, React.ReactNode][] = [
    [t("cycleStarted"), momentLabel(start, locale)],
    [
      t("lastSample"),
      counter ? momentLabel(counter.updated, locale) : t("waitingSample"),
    ],
    [
      t("lifetimeUsage"),
      <bdi key="life" dir="ltr">
        {counter ? trafficBytes(counter.received + counter.sent, locale) : "—"}
      </bdi>,
    ],
    [
      t("counterSource"),
      !counter
        ? "—"
        : counter.source === "nftables"
          ? t("nftAccounting")
          : t("usageSourceInterface"),
    ],
  ];
  return (
    <div className="flex min-w-0 flex-col gap-5">
      {error && (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      <section
        className="usage-one surface"
        data-usage-state={row.state}
        aria-label={row.name}
      >
        <header>
          <span className="usage-glyph" aria-hidden>
            {group === "forward" ? (
              <EngineGlyph engine={row.engine} />
            ) : (
              <Icon className="size-4" />
            )}
          </span>
          <div className="min-w-0 flex-1">
            <h2>
              <bdi>{row.name}</bdi>
              {row.state !== "on" && (
                <span className="usage-state-tag">
                  {t(`usageState_${row.state}`)}
                </span>
              )}
            </h2>
            <p>
              <bdi>{engineName(row.engine)}</bdi>
              {row.port && (
                <>
                  {" · "}
                  <bdi dir="ltr">{row.port}</bdi>
                </>
              )}
              {" · "}
              <bdi>{policy?.label || t("unassignedCustomer")}</bdi>
            </p>
          </div>
          {row.state === "on" && <LiveRateBadge id={row.id} name={row.name} />}
        </header>
        {row.state !== "on" && (
          <p className="usage-note is-start">
            {t(`usageDetails_${row.state}`)}
          </p>
        )}
        <div className="usage-one-figures">
          <div className="flex min-w-0 flex-col gap-3">
            <h3>{t("cycleTotals")}</h3>
            <p className="usage-chart-figure">
              {used ? (
                <AnimatedNumber
                  value={total}
                  format={(v) => trafficBytes(v, locale)}
                />
              ) : (
                "—"
              )}
              {used && price > 0 && (
                <bdi className="usage-chart-cost">
                  {money(usageCost(total, price), currency, locale)}
                </bdi>
              )}
            </p>
            {used && (
              <div className="usage-cycle">
                <span className="usage-split" aria-hidden>
                  <i
                    data-dir="received"
                    style={{
                      inlineSize: `${(100 * used.received) / (total || 1)}%`,
                    }}
                  />
                  <i
                    data-dir="sent"
                    style={{
                      inlineSize: `${(100 * used.sent) / (total || 1)}%`,
                    }}
                  />
                </span>
                <p>
                  {(
                    [
                      ["received", ArrowDown],
                      ["sent", ArrowUp],
                    ] as const
                  ).map(([key, Glyph]) => (
                    <span key={key} data-dir={key}>
                      <Glyph aria-hidden />
                      {t(key)}
                      <bdi dir="ltr" className="font-medium text-foreground">
                        {trafficBytes(used[key], locale)}
                      </bdi>
                      {total > 0 && (
                        <bdi dir="ltr">
                          {number((100 * used[key]) / total, locale)}%
                        </bdi>
                      )}
                    </span>
                  ))}
                </p>
              </div>
            )}
          </div>
          <div className="flex min-w-0 flex-col gap-3">
            <h3 className="flex items-center gap-1">
              {t("cycleQuota")}
              {policy?.limit && !policy.stop_on_limit ? (
                <HelpTip>{t("advisoryQuota")}</HelpTip>
              ) : null}
            </h3>
            <QuotaStatus
              counter={counter}
              policy={policy}
              forecast={metrics.forecasts?.[row.id]}
              blocked={metrics.blocked?.[row.id]}
            />
          </div>
        </div>
        <TrafficActions
          id={row.id}
          name={row.name}
          removed={row.state === "removed"}
          policy={policy}
          revision={metrics.revision}
          disabled={busy}
          run={run}
          refresh={refresh}
          canAutoPause={canAutoPause(metrics, row.id)}
        />
        <dl className="usage-facts">
          {facts.map(([label, value]) => (
            <div key={label}>
              <dt>{label}</dt>
              <dd>{value}</dd>
            </div>
          ))}
        </dl>
      </section>
      {metrics.settings.retention_hours ? (
        <PeriodCard
          id={row.id}
          view={view}
          pending={pending}
          range={range}
          onRange={onRange}
          price={price}
          currency={currency}
        />
      ) : (
        <UsageNoRecord busy={busy} onKeepRecord={onKeepRecord} />
      )}
      {counter && (
        <UsageCycles
          cycles={[
            ...(archive?.cycles ?? []),
            {
              start,
              // A removed connection's last cycle ended with it.
              end: row.state === "removed" ? counter.updated : "",
              ...cycleUsage(counter),
              label: policy?.label,
            },
          ]}
          price={price}
          currency={currency}
        />
      )}
    </div>
  );
}

/** Any period of this connection, with its two directions stacked. */
function PeriodCard({
  id,
  view,
  pending,
  range,
  onRange,
  price,
  currency,
}: {
  id: string;
  view?: UsageView;
  pending: boolean;
  range: UsageRange;
  onRange: (range: UsageRange) => void;
  price: number;
  currency?: string;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const [table, setTable] = useState(false);
  const model = view && usageDirections(view, id);
  const shown = (view?.range as UsageRange) ?? range;
  return (
    <section
      className="usage-chart-card surface"
      aria-label={t("usageChartTitle")}
    >
      <header className="usage-chart-head">
        <div className="usage-chart-total">
          <h2>{t("usageChartTitle")}</h2>
          {model ? (
            <>
              <p className="usage-chart-figure">
                <AnimatedNumber
                  value={model.total}
                  format={(v) => trafficBytes(v, locale)}
                />
                {price > 0 && (
                  <bdi className="usage-chart-cost">
                    {money(usageCost(model.total, price), currency, locale)}
                  </bdi>
                )}
              </p>
              <UsageChange
                change={model.change}
                period={t(`usagePrev_${shown}`)}
              />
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
      ) : !model.total ? (
        <p className="usage-empty">{t("usageEmpty")}</p>
      ) : table ? (
        <UsageTable model={model} range={shown} step={view.step} nameOf={t} />
      ) : (
        <>
          <UsagePlot
            model={model}
            range={shown}
            step={view.step}
            nameOf={t}
            stale={pending}
          />
          <ul className="usage-key">
            {model.series.map((s) => (
              <li key={s.id}>
                <i data-series={s.slot} aria-hidden />
                {t(s.id)}
                <bdi dir="ltr">{trafficBytes(s.total, locale)}</bdi>
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}
