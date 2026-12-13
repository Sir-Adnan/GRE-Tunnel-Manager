// The stacked columns of the usage chart. Plain elements, so colors, gaps and
// motion come from CSS (styles/usage-chart.css) and a column is a real button:
// hover, tap or the arrow keys show what it holds. Time runs left to right in
// both languages, as in every chart of the panel.
import { useContext, useRef, useState, type KeyboardEvent } from "react";
import { LocaleContext, useT } from "@/lib/i18n";
import { trafficBytes } from "@/lib/format";
import type { UsageChartModel, UsageRange } from "./usage-chart";
import { axisLabel, columnLabel } from "./usage-time";

export function UsagePlot({
  model,
  range,
  step,
  nameOf,
  stale,
}: {
  model: UsageChartModel;
  range: UsageRange;
  step: number;
  nameOf: (id: string) => string;
  /** A new period is loading; this one stays, dimmed. */
  stale: boolean;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const [active, setActive] = useState<number>();
  const plot = useRef<HTMLDivElement>(null);
  const last = model.columns.length - 1;
  const column = active === undefined ? undefined : model.columns[active];
  function move(event: KeyboardEvent) {
    const from = active ?? last;
    const next = {
      ArrowRight: Math.min(last, from + 1),
      ArrowLeft: Math.max(0, from - 1),
      Home: 0,
      End: last,
    }[event.key];
    if (event.key === "Escape") setActive(undefined);
    if (next === undefined) return;
    event.preventDefault();
    plot.current
      ?.querySelectorAll<HTMLButtonElement>(".usage-column")
      [next]?.focus();
  }
  return (
    <div className="usage-plot" dir="ltr" data-stale={stale || undefined}>
      <div className="usage-axis" aria-hidden>
        {model.ticks.map((tick) => (
          <span key={tick} style={{ bottom: `${(100 * tick) / model.max}%` }}>
            {trafficBytes(tick, locale)}
          </span>
        ))}
      </div>
      <div
        ref={plot}
        className="usage-columns"
        role="group"
        aria-label={t("usageChartTitle")}
        onKeyDown={move}
        onPointerLeave={() => setActive(undefined)}
        onBlur={(event) => {
          if (!event.currentTarget.contains(event.relatedTarget))
            setActive(undefined);
        }}
      >
        <span className="usage-grid" aria-hidden>
          {model.ticks.map((tick) => (
            <i key={tick} style={{ bottom: `${(100 * tick) / model.max}%` }} />
          ))}
        </span>
        {model.columns.map((c, i) => (
          <button
            key={`${range}-${i}`}
            type="button"
            className="usage-column"
            data-active={i === active || undefined}
            tabIndex={i === (active ?? last) ? 0 : -1}
            aria-label={`${columnLabel(range, c.time, step, locale)}: ${trafficBytes(c.total, locale)}`}
            onPointerEnter={() => setActive(i)}
            onFocus={() => setActive(i)}
            onClick={() => setActive(i)}
          >
            <span
              className="usage-bar"
              style={{
                height: `${(100 * c.total) / model.max}%`,
                animationDelay: `${i * 9}ms`,
              }}
            >
              {model.series.map((s, n) =>
                c.parts[n] ? (
                  <span
                    key={s.id}
                    data-series={s.slot}
                    style={{ flexGrow: c.parts[n] / c.total }}
                  />
                ) : null,
              )}
            </span>
            <span className="usage-tick">
              {axisLabel(range, c.time, i, locale)}
            </span>
          </button>
        ))}
        {column && (
          <div
            className="usage-tip"
            role="status"
            dir={locale === "fa" ? "rtl" : "ltr"}
            data-side={active! > last / 2 ? "left" : "right"}
            style={{
              [active! > last / 2 ? "right" : "left"]:
                `${(100 * (active! > last / 2 ? last - active! : active! + 1)) / (last + 1)}%`,
            }}
          >
            <p>
              <bdi>{columnLabel(range, column.time, step, locale)}</bdi>
            </p>
            <strong>
              <bdi dir="ltr">{trafficBytes(column.total, locale)}</bdi>
            </strong>
            <ul>
              {model.series.map((s, n) =>
                column.parts[n] ? (
                  <li key={s.id}>
                    <i data-series={s.slot} aria-hidden />
                    <bdi dir="ltr">{trafficBytes(column.parts[n], locale)}</bdi>
                    <span dir="auto">{nameOf(s.id)}</span>
                  </li>
                ) : null,
              )}
            </ul>
            {/* One connection's chart already lists the two directions. */}
            {typeof model.series[0]?.slot === "number" && (
              <p>
                {t("received")}{" "}
                <bdi dir="ltr">{trafficBytes(column.received, locale)}</bdi>
                {" · "}
                {t("sent")}{" "}
                <bdi dir="ltr">{trafficBytes(column.sent, locale)}</bdi>
              </p>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
