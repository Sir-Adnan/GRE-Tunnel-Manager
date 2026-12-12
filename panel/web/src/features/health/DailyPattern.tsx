// When a path is slow: the 24 hours of a day averaged over its last week.
import { useContext } from "react";
import { Skeleton } from "@/components/ui/skeleton";
import { useLoaded } from "@/features/operations/hooks";
import { number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { dailyPattern } from "./daily";
import { milliseconds, percent } from "./format";
import { latencyPath, type LatencyHistory } from "./latency";

const clock = (hour: number) => `${String(hour).padStart(2, "0")}:00`;

export function DailyPattern({ owner }: { owner: string }) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const { value, error } = useLoaded<LatencyHistory>(
    latencyPath(owner, "7d"),
    () => 1800,
  );
  if (error) return null;
  const pattern = dailyPattern(value?.daily);
  const peak = Math.max(1, ...(pattern?.hours.map((h) => h.mean ?? 0) ?? []));
  return (
    <section className="daily" aria-busy={!value}>
      <header>
        <h4>{t("dailyTitle")}</h4>
        <p>
          {!value
            ? t("dailyHelp")
            : !pattern
              ? t("dailyWaiting")
              : pattern.from === undefined
                ? t("dailyCalm")
                : t(pattern.loss ? "dailyBusyLoss" : "dailyBusy")
                    .replace("{a}", clock(pattern.from))
                    .replace("{b}", clock(pattern.to!))
                    .replace("{ms}", number(pattern.extra ?? 0, locale))
                    .replace("{loss}", percent(pattern.loss, locale))}
        </p>
      </header>
      {!value ? (
        <Skeleton className="h-20 w-full" />
      ) : (
        pattern && (
          <>
            <ol className="daily-bars" dir="ltr" aria-label={t("dailyTitle")}>
              {pattern.hours.map((h) => {
                const text = `${clock(h.hour)} · ${milliseconds(h.mean, locale)}${
                  h.loss
                    ? ` · ${t("qualityLoss")} ${percent(h.loss, locale)}`
                    : ""
                }`;
                return (
                  <li
                    key={h.hour}
                    data-busy={h.busy || undefined}
                    title={text}
                    aria-label={text}
                  >
                    <i style={{ height: `${((h.mean ?? 0) / peak) * 100}%` }} />
                  </li>
                );
              })}
            </ol>
            <div className="daily-axis" dir="ltr" aria-hidden>
              {[0, 6, 12, 18].map((hour) => (
                <span key={hour}>{clock(hour)}</span>
              ))}
            </div>
          </>
        )
      )}
    </section>
  );
}
