import { useContext } from "react";
import { LocaleContext, useT } from "@/lib/i18n";
import type { HealthView } from "@/features/operations/types";
import {
  milliseconds,
  percent,
  stamp,
  uptimeTone,
} from "@/features/health/format";
import { Sparkline, UptimeBars } from "@/features/health/Indicators";

/**
 * The tunnel's link quality from Health checks, on its card: latency now, the
 * last checks as a line, uptime over 24 hours and one cell per hour. Nothing is
 * measured here; with monitoring off the card says how to turn it on.
 */
export function GreQuality({
  id,
  name,
  view,
}: {
  id: string;
  name: string;
  view?: HealthView;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  if (!view) return null;
  const watched = view.settings.enabled && !view.settings.ignore?.includes(id);
  const owner = watched
    ? view.owners.find((candidate) => candidate.owner === id)
    : undefined;
  if (!owner)
    return (
      <p className="gre-quality is-empty">
        {t(watched ? "greQualityWaiting" : "greQualityOff")}
      </p>
    );
  const main = owner.targets.find((target) => target.kind !== "service");
  const hourStart =
    Math.floor(new Date(view.time).getTime() / 3600000) * 3600000;
  return (
    <section
      className="gre-quality"
      aria-label={`${t("greQuality")} · ${name}`}
    >
      <div className="gre-quality-head">
        <span className="text-muted-foreground">{t("greQuality")}</span>
        {main && (
          <Sparkline
            points={main.recent}
            label={`${t("healthRecentChecks")} · ${name}`}
          />
        )}
        <span className="gre-quality-figures">
          <bdi dir="ltr" title={t("healthLatency")}>
            {milliseconds(owner.latency_ms, locale)}
          </bdi>
          <span
            data-tone={uptimeTone(owner.uptime_24h)}
            className="gre-quality-uptime"
            title={t("healthUptime24hDetail").replace(
              "{v}",
              percent(owner.uptime_24h, locale),
            )}
          >
            {percent(owner.uptime_24h, locale)}
          </span>
        </span>
      </div>
      <UptimeBars
        className="health-hours"
        cells={owner.hours}
        label={`${t("healthLast24h")} · ${name}`}
        cellLabel={(i) =>
          stamp(hourStart - (23 - i) * 3600000, locale, view.timezone, false)
        }
      />
    </section>
  );
}
