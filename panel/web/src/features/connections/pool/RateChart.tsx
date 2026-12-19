import { useContext, useState } from "react";
import { LocaleContext, useT } from "@/lib/i18n";
import { bitRate } from "@/lib/format";
import type { Point } from "./analysis";

const clock = (time: number) =>
  new Date(time).toLocaleTimeString("en-GB", { hour12: false });
export function RateChart({ points, id }: { points: Point[]; id: string }) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const [minutes, setMinutes] = useState(5);
  const [selected, pick] = useState<number>();
  const end = points.at(-1)?.time ?? 0;
  const data = points.filter(
    (p) => p.time > end - minutes * 60000 && p.rates[id],
  );
  if (!data.length) return <p className="pool-note">{t("poolWait")}</p>;
  const start = data[0].time;
  const max = Math.max(
    1,
    ...data.flatMap((p) => [p.rates[id].out, p.rates[id].back]),
  );
  const index = data.findIndex((p) => p.time === selected);
  const current = index < 0 ? data.length - 1 : index;
  const point = data[current];
  const x = (time: number) =>
    end === start ? 500 : (500 * (time - start)) / (end - start);
  const y = (n: number) => 92 - (84 * n) / max;
  const directions = ["out", "back"] as const;
  return (
    <div className="pool-chart">
      <div className="pool-head">
        <time dir="ltr">{clock(point.time)}</time>
        <div className="pool-range" role="group" aria-label={t("poolWindow")}>
          {[1, 5, 60].map((m) => (
            <button
              key={m}
              type="button"
              aria-pressed={m === minutes}
              onClick={() => {
                setMinutes(m);
                pick(undefined);
              }}
            >
              {t("nftMinutes").replace("{n}", String(m))}
            </button>
          ))}
        </div>
      </div>
      <div className="pool-legend">
        {directions.map((d) => (
          <span key={d} data-dir={d}>
            {t(d === "out" ? "flowOut" : "flowBack")}{" "}
            <bdi dir="ltr">{bitRate(point.rates[id][d], locale)}</bdi>
          </span>
        ))}
      </div>
      <div dir="ltr" className="pool-plot">
        <svg
          aria-hidden="true"
          viewBox="0 0 500 100"
          preserveAspectRatio="none"
        >
          {[8, 50, 92].map((h) => (
            <path
              key={h}
              d={"M0 " + h + "H500"}
              stroke="var(--border)"
              strokeDasharray="3 4"
            />
          ))}
          <path
            d={"M" + x(point.time) + " 0V100"}
            stroke="var(--muted-foreground)"
            strokeDasharray="2 3"
          />
          {directions.map((d) => (
            <g key={d} data-dir={d}>
              <polyline
                points={data
                  .map((p) => x(p.time) + "," + y(p.rates[id][d]))
                  .join(" ")}
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                vectorEffect="non-scaling-stroke"
                strokeLinejoin="round"
              />
              <circle
                cx={x(point.time)}
                cy={y(point.rates[id][d])}
                r="3"
                fill="currentColor"
              />
            </g>
          ))}
        </svg>
        {data.length > 1 && (
          <input
            type="range"
            min={0}
            max={data.length - 1}
            value={current}
            onChange={(e) => pick(data[Number(e.target.value)].time)}
            aria-label={t("poolSample")}
            aria-valuetext={[
              clock(point.time),
              ...directions.map(
                (d) =>
                  t(d === "out" ? "flowOut" : "flowBack") +
                  " " +
                  bitRate(point.rates[id][d], locale),
              ),
            ].join(", ")}
          />
        )}
      </div>
      <div className="pool-head pool-note" dir="ltr">
        <span>{clock(start)}</span>
        <span>{clock(end)}</span>
      </div>
    </div>
  );
}
