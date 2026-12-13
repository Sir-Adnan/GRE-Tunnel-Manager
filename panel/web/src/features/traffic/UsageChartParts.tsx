// What the Usage chart and one connection's chart share.
import { useContext } from "react";
import { History, Loader2, TrendingDown, TrendingUp } from "lucide-react";
import { Button } from "@/components/ui/button";
import { number, trafficBytes } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import type { UsageChartModel, UsageRange } from "./usage-chart";
import { columnLabel } from "./usage-time";

/** History is off: one line and the button that starts it. */
export function UsageNoRecord({
  busy,
  onKeepRecord,
}: {
  busy: boolean;
  onKeepRecord: () => void;
}) {
  const t = useT();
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
}

/** How a period compares with the one before it. */
export function UsageChange({
  change,
  period,
}: {
  change?: number;
  period: string;
}) {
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
export function UsageTable({
  model,
  range,
  step,
  nameOf,
}: {
  model: UsageChartModel;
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
