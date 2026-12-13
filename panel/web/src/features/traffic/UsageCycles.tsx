// The current cycle and the ones before it, newest first. A cycle runs from
// one reset to the next, so their lengths differ: the daily average compares.
import { useContext } from "react";
import { HelpTip } from "@/components/help";
import type { TrafficArchive } from "@/lib/api";
import { money, number, trafficBytes } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { usageCost } from "./usage-chart";
import { cycleDays, dayLabel } from "./usage-time";

export function UsageCycles({
  cycles,
  price,
  currency,
}: {
  /** Oldest first; the running cycle has no end. */
  cycles: TrafficArchive["cycles"];
  price: number;
  currency?: string;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const max = Math.max(1, ...cycles.map((c) => c.received + c.sent));
  return (
    <section className="usage-cycles surface" aria-labelledby="usage-cycles">
      <header>
        <h2 id="usage-cycles">{t("usageCycles")}</h2>
        <HelpTip>{t("usageCyclesHelp")}</HelpTip>
      </header>
      <ul>
        {[...cycles].reverse().map((c) => {
          const total = c.received + c.sent;
          const days = cycleDays(c.start, c.end);
          return (
            <li key={c.end || "now"} data-now={!c.end || undefined}>
              <div className="usage-cycle-when">
                <span>
                  <bdi>{dayLabel(c.start, locale)}</bdi>
                  {" – "}
                  {c.end ? (
                    <bdi>{dayLabel(c.end, locale)}</bdi>
                  ) : (
                    t("usageCycleNow")
                  )}
                </span>
                <small>
                  {days < 1
                    ? t("usageCycleShort")
                    : t("usageCycleDays").replace("{n}", number(days, locale))}
                  {c.label && (
                    <>
                      {" · "}
                      <bdi>{c.label}</bdi>
                    </>
                  )}
                </small>
              </div>
              <span className="usage-split" aria-hidden>
                <i
                  data-dir="received"
                  style={{ inlineSize: `${(100 * c.received) / max}%` }}
                />
                <i
                  data-dir="sent"
                  style={{ inlineSize: `${(100 * c.sent) / max}%` }}
                />
              </span>
              <div className="usage-cycle-total">
                <strong>
                  <bdi dir="ltr">{trafficBytes(total, locale)}</bdi>
                </strong>
                <small>
                  {days >= 1 &&
                    t("outlookPerDay").replace(
                      "{bytes}",
                      trafficBytes(total / days, locale),
                    )}
                  {days >= 1 && price > 0 && " · "}
                  {price > 0 && (
                    <bdi>
                      {money(usageCost(total, price), currency, locale)}
                    </bdi>
                  )}
                </small>
              </div>
            </li>
          );
        })}
      </ul>
      {cycles.length < 2 && (
        <p className="usage-cycles-note">{t("usageCyclesNone")}</p>
      )}
    </section>
  );
}
