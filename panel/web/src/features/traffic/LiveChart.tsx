// Received and sent over the last minute on one speed axis. It fills the
// card it is in; pointing at it reads the exact speeds of that moment. The
// figures above it carry the same values for assistive tech.
import { useContext, useId, useRef, useState, type PointerEvent } from "react";
import { ArrowDown, ArrowUp } from "lucide-react";
import { bitRate, number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { useDrift } from "@/lib/motion";
import { refreshSeconds, useRefresh } from "@/lib/refresh";
import { sparkArea, sparkPath } from "@/lib/sparkline";
import { liveWindow, rateTicks, sampleAt, sampleX } from "./live-chart";

const width = 600,
  height = 200;

export function LiveChart({
  received,
  sent,
}: {
  received: readonly number[];
  sent: readonly number[];
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const fill = useId();
  const { choice } = useRefresh("live");
  const seconds = refreshSeconds(choice);
  const count = received.length;
  const samples = liveWindow(count);
  const ticks = rateTicks(Math.max(0, ...received, ...sent));
  const max = ticks.at(-1)!;
  const down = sparkPath(received, width, height, max, samples);
  const up = sparkPath(sent, width, height, max, samples);
  const lines = useRef<SVGGElement>(null);
  useDrift(lines, received, width / (samples - 1), seconds);
  const [pointer, setPointer] = useState<number>();
  const active =
    pointer === undefined || count < 2 ? undefined : sampleAt(pointer, count);
  function point(event: PointerEvent<HTMLDivElement>) {
    const box = event.currentTarget.getBoundingClientRect();
    setPointer((event.clientX - box.left) / box.width);
  }
  const ago = (back: number) =>
    back > 0 && seconds > 0
      ? t("liveAgo").replace("{n}", number(back * seconds, locale))
      : t("liveNow");
  return (
    <div className="live-chart" dir="ltr" aria-hidden>
      <div className="live-axis">
        {ticks.map((tick) => (
          <span key={tick} style={{ bottom: `${(100 * tick) / max}%` }}>
            {bitRate(tick, locale)}
          </span>
        ))}
      </div>
      <div
        className="live-plot"
        onPointerMove={point}
        onPointerDown={point}
        onPointerLeave={() => setPointer(undefined)}
      >
        {ticks.map((tick) => (
          <i key={tick} style={{ bottom: `${(100 * tick) / max}%` }} />
        ))}
        <svg viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none">
          <defs>
            {(["received", "sent"] as const).map((key) => (
              <linearGradient
                key={key}
                id={`${fill}${key}`}
                data-dir={key}
                x1="0"
                y1="0"
                x2="0"
                y2="1"
              >
                <stop offset="0" stopOpacity="0.28" />
                <stop offset="1" stopOpacity="0" />
              </linearGradient>
            ))}
          </defs>
          <g ref={lines}>
            {(
              [
                ["received", down],
                ["sent", up],
              ] as const
            ).map(
              ([key, line]) =>
                line && (
                  <g key={key} data-dir={key}>
                    <path
                      fill={`url(#${fill}${key})`}
                      d={sparkArea(line, height)}
                    />
                    <path className="live-line" d={line} />
                  </g>
                ),
            )}
          </g>
        </svg>
        {count > 1 &&
          (
            [
              ["received", received, ArrowDown],
              ["sent", sent, ArrowUp],
            ] as const
          ).map(([key, values, Icon]) => (
            <b
              key={key}
              data-dir={key}
              style={{
                left: `${sampleX(active ?? count - 1, count)}%`,
                bottom: `${(100 * values[active ?? count - 1]) / max}%`,
              }}
            >
              <Icon />
            </b>
          ))}
        {active !== undefined && (
          <>
            <u style={{ left: `${sampleX(active, count)}%` }} />
            <div
              className="live-tip"
              dir={locale === "fa" ? "rtl" : "ltr"}
              style={
                sampleX(active, count) > 50
                  ? { right: `${100 - sampleX(active, count)}%` }
                  : { left: `${sampleX(active, count)}%` }
              }
            >
              <p>{ago(count - 1 - active)}</p>
              {(
                [
                  ["received", received],
                  ["sent", sent],
                ] as const
              ).map(([key, values]) => (
                <p key={key} data-dir={key}>
                  <i />
                  {t(key)}
                  <strong dir="ltr">{bitRate(values[active], locale)}</strong>
                </p>
              ))}
            </div>
          </>
        )}
        <div className="live-times" dir="ltr">
          <span dir="auto">{ago(samples - 1)}</span>
          <span dir="auto">{t("liveNow")}</span>
        </div>
      </div>
    </div>
  );
}
