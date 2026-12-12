import { useContext } from "react";
import type { QuotaForecast } from "@/lib/api";
import { number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { daysUntil } from "./usage-chart";

/** When a quota fills at the current pace: days, or hours under two days. */
export function ForecastText({
  forecast,
  reached,
  blocked,
}: {
  forecast?: QuotaForecast;
  reached: boolean;
  blocked?: boolean;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  if (blocked || reached) return t(blocked ? "outlookPaused" : "outlookFull");
  if (!forecast?.full_at) return t("outlookUnknown");
  const days = daysUntil(forecast.full_at);
  if (days < 2)
    return t("outlookHours").replace(
      "{n}",
      number(Math.max(1, Math.round(days * 24)), locale),
    );
  return t("outlookDays").replace("{n}", number(Math.round(days), locale));
}
