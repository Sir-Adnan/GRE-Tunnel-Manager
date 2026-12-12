// One time axis above every list of paths, so their bars line up and a
// problem that hit several at once shows as one column.
import { useContext } from "react";
import { LocaleContext, useT } from "@/lib/i18n";
import { dayLabel, stamp } from "./format";
import { barTime, type HealthSpan } from "./timeline";

export function TimeAxis({
  span,
  time,
  timezone,
  count,
}: {
  span: HealthSpan;
  time: string;
  timezone: string;
  /** Bars in each row. */
  count: number;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const marks = [0, 0.25, 0.5, 0.75].map((part) => {
    const at = barTime(span, time, count, Math.floor(count * part));
    return {
      part,
      text:
        span === "24h"
          ? stamp(at, locale, timezone, false)
          : dayLabel(at, locale, timezone, false),
    };
  });
  return (
    <div className="health-axis" aria-hidden>
      <div className="health-axis-marks" dir="ltr">
        {marks.map(({ part, text }) => (
          <span key={part} style={{ left: `${part * 100}%` }}>
            <bdi>{text}</bdi>
          </span>
        ))}
        <span className="is-now">{t("axisNow")}</span>
      </div>
    </div>
  );
}
