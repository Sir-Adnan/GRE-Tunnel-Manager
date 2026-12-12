import { useContext } from "react";
import { HelpTip } from "@/components/help";
import { LocaleContext, useT } from "@/lib/i18n";
import { number, trafficBytes } from "@/lib/format";
import type { Metrics, QuotaForecast, TrafficPolicy } from "@/lib/api";
import { quotaTone, quotaUsage } from "./accounting";
import { ForecastText } from "./ForecastText";
import { QuotaMeter } from "./QuotaMeter";

/**
 * One quota presentation for the list, phone rows and details: how full, of
 * how much, then the bar. The forecast line shows where one is passed.
 */
export function QuotaStatus({
  counter,
  policy,
  blocked = false,
  forecast,
}: {
  counter?: Metrics["counters"][string];
  policy?: TrafficPolicy;
  blocked?: boolean;
  forecast?: QuotaForecast;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  if (!policy?.limit) return <span className="quota-none">{t("noQuota")}</span>;
  const q = quotaUsage(counter, policy);
  const tone = quotaTone(q);
  return (
    <div className="quota" data-tone={tone}>
      <p className="quota-line">
        <strong>
          <bdi dir="ltr">{counter ? `${number(q.percent, locale)}%` : "—"}</bdi>
        </strong>
        <span>
          {blocked || q.reached
            ? t(blocked ? "quotaPaused" : "quotaReached")
            : t("outlookUsed")
                .replace("{used}", trafficBytes(q.used, locale))
                .replace("{limit}", trafficBytes(policy.limit, locale))}
          {policy.direction !== "total" && <> · {t(policy.direction)}</>}
        </span>
        {policy.stop_on_limit && (
          <HelpTip label={t("autoPause")}>{t("autoPauseHelp")}</HelpTip>
        )}
      </p>
      <QuotaMeter percent={q.percent} tone={tone} />
      {forecast && !q.reached && (
        <p className="quota-when">
          <ForecastText forecast={forecast} reached={false} />
        </p>
      )}
    </div>
  );
}
