// Every quota on one card, the fullest first: aligned rows, so the bars and
// the dates compare at a glance.
import { useContext, useState } from "react";
import { CalendarClock, ChevronRight, CircleAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import { HelpTip } from "@/components/help";
import type { Metrics } from "@/lib/api";
import { number, trafficBytes } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { quotaTone, quotaUsage } from "./accounting";
import { ForecastText } from "./ForecastText";
import { QuotaMeter } from "./QuotaMeter";
import type { TrafficResource } from "./resources";

const shown = 5;

export function QuotaOutlook({
  metrics,
  resources,
  onDetails,
}: {
  metrics: Metrics;
  resources: TrafficResource[];
  onDetails: (id: string) => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const [all, setAll] = useState(false);
  const rows = resources
    .flatMap((r) => {
      const policy = metrics.policies?.[r.id],
        counter = metrics.counters[r.id];
      if (!policy?.limit || !counter) return [];
      const quota = quotaUsage(counter, policy),
        forecast = metrics.forecasts?.[r.id];
      return [
        {
          ...r,
          policy,
          quota,
          forecast,
          tone: quotaTone(quota, forecast?.full_at),
        },
      ];
    })
    .sort((a, b) => b.quota.percent - a.quota.percent);
  if (!rows.length) return null;
  return (
    <section className="outlook surface" aria-labelledby="outlook-title">
      <header>
        <h2 id="outlook-title">{t("outlookTitle")}</h2>
        <HelpTip>{t("outlookHelp")}</HelpTip>
        <span className="list-group-count">
          <bdi dir="ltr">{number(rows.length, locale)}</bdi>
        </span>
      </header>
      <ul>
        {(all ? rows : rows.slice(0, shown)).map((r) => {
          const When = r.tone === "ok" ? CalendarClock : CircleAlert;
          return (
            <li key={r.id}>
              <button
                type="button"
                className="outlook-row"
                data-tone={r.tone}
                onClick={() => onDetails(r.id)}
              >
                <span className="outlook-name">
                  <bdi>{r.name || r.id}</bdi>
                  {r.policy.label && <small>{r.policy.label}</small>}
                </span>
                <strong className="outlook-percent">
                  <bdi dir="ltr">{number(r.quota.percent, locale)}%</bdi>
                </strong>
                <QuotaMeter
                  percent={r.quota.percent}
                  tone={r.tone}
                  name={r.name || r.id}
                />
                <span className="outlook-used">
                  <span>
                    {t("outlookUsed")
                      .replace("{used}", trafficBytes(r.quota.used, locale))
                      .replace("{limit}", trafficBytes(r.policy.limit, locale))}
                  </span>
                  {r.forecast && (
                    <small>
                      {t("outlookPerDay").replace(
                        "{bytes}",
                        trafficBytes(r.forecast.per_day, locale),
                      )}
                    </small>
                  )}
                </span>
                <span className="outlook-when">
                  <When aria-hidden />
                  <span>
                    <ForecastText
                      forecast={r.forecast}
                      reached={r.quota.reached}
                      blocked={metrics.blocked?.[r.id]}
                    />
                  </span>
                </span>
                <ChevronRight
                  aria-hidden
                  className="outlook-chevron rtl:rotate-180"
                />
              </button>
            </li>
          );
        })}
      </ul>
      {rows.length > shown && (
        <div className="usage-more">
          <Button variant="ghost" size="sm" onClick={() => setAll((v) => !v)}>
            {all
              ? t("showLess")
              : t("showAllN").replace("{n}", number(rows.length, locale))}
          </Button>
        </div>
      )}
    </section>
  );
}
