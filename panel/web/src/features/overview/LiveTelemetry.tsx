// What the server itself is doing now: processor, memory and network. Four
// readings with the same lines (a ring or an arrow, the value, one fact and a
// trend), side by side or two by two by the room there is.
import { useContext, type ReactNode } from "react";
import {
  ArrowDown,
  ArrowUp,
  Cpu,
  MemoryStick,
  type LucideIcon,
} from "lucide-react";
import { HelpTip } from "@/components/help";
import { Figure } from "@/components/Figure";
import { LivePace } from "@/components/LivePace";
import { Sparkline } from "@/components/Sparkline";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { bitRate, number, trafficBytes } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { loadTone } from "./figures";
import { useHostTelemetry } from "./useHostTelemetry";

function Vital({
  icon: Icon,
  label,
  help,
  value,
  fact,
  percent,
  way,
  trend,
  samples,
  max,
}: {
  icon: LucideIcon;
  label: string;
  help: string;
  value: string;
  fact: ReactNode;
  /** Fills the ring; a reading without a limit has none. */
  percent?: number;
  way?: "in" | "out";
  trend: readonly number[];
  /** Readings in a minute at the chosen pace. */
  samples: number;
  max?: number;
}) {
  return (
    <div
      className="vital"
      data-tone={loadTone(percent)}
      data-way={way}
      title={help}
    >
      <dt>
        <span className="vital-ring" aria-hidden>
          <svg viewBox="0 0 44 44">
            <circle cx="22" cy="22" r="20" pathLength={100} />
            {percent != null && (
              <circle
                className="vital-fill"
                cx="22"
                cy="22"
                r="20"
                pathLength={100}
                strokeDasharray={`${Math.min(100, Math.max(0, percent))} 100`}
              />
            )}
          </svg>
          <Icon />
        </span>
        <span className="vital-name">{label}</span>
      </dt>
      <dd className="vital-value">
        <Figure>{value}</Figure>
      </dd>
      <dd className="vital-fact">
        <bdi>{fact}</bdi>
      </dd>
      <dd className="vital-trend" aria-hidden>
        <Sparkline
          values={trend}
          max={max}
          samples={samples}
          className="is-wide"
        />
      </dd>
    </div>
  );
}

export function LiveTelemetry({ load }: { load?: string }) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { sample: last, trends, samples, error } = useHostTelemetry();
  // An old reading is not shown as the state of now.
  const sample = error ? undefined : last;
  const memory = sample?.memory_total
    ? (100 * (sample.memory_total - sample.memory_available)) /
      sample.memory_total
    : undefined;
  const share = (value?: number | null) =>
    value == null ? "—" : `${number(value, locale, 1)}%`;
  const peak = (trend: readonly number[]) =>
    trend.length
      ? t("vitalPeak").replace(
          "{v}",
          `\u2068${bitRate(Math.max(...trend), locale)}\u2069`,
        )
      : "—";
  const networkHelp = t("vitalPeakHelp").replace(
    "{i}",
    sample?.interfaces.join(", ") || "—",
  );
  const sampledAt =
    last &&
    new Date(last.time).toLocaleTimeString(
      locale === "fa" ? "fa-IR-u-nu-latn" : "en-US",
    );
  const state = error
    ? "liveUnavailable"
    : sample?.window_seconds
      ? undefined
      : "liveMeasuring";
  return (
    <Card className="vitals-card" data-testid="live-telemetry">
      <CardHeader>
        <div className="flex items-center justify-between gap-3">
          <div className="flex min-w-0 items-center gap-1">
            <CardTitle className="truncate">{t("serverLive")}</CardTitle>
            <HelpTip>
              {t("serverLiveHelp")}
              {last && (
                <span className="mt-2 block">
                  {t("defaultRouteInterfaces")}{" "}
                  <bdi dir="ltr">{last.interfaces.join(", ") || "—"}</bdi>
                  {" · "}
                  {t("lastSample")} <bdi>{sampledAt}</bdi>
                </span>
              )}
            </HelpTip>
          </div>
          <LivePace
            state={state}
            title={last && `${t("lastSample")} ${sampledAt}`}
          />
        </div>
      </CardHeader>
      <CardContent>
        <div className="vitals-frame">
          <dl className="vitals">
            <Vital
              icon={Cpu}
              label={t("cpuUsage")}
              help={t("vitalLoadHelp")}
              value={share(sample?.cpu_percent)}
              percent={sample?.cpu_percent ?? undefined}
              fact={
                load
                  ? t("vitalLoad").replace("{v}", `\u2068${load}\u2069`)
                  : "—"
              }
              trend={trends.cpu}
              samples={samples}
              max={100}
            />
            <Vital
              icon={MemoryStick}
              label={t("vitalMemory")}
              help={t("memory")}
              value={share(memory)}
              percent={memory}
              fact={
                sample?.memory_total ? (
                  <bdi dir="ltr">
                    {trafficBytes(
                      sample.memory_total - sample.memory_available,
                      locale,
                    )}{" "}
                    / {trafficBytes(sample.memory_total, locale)}
                  </bdi>
                ) : (
                  "—"
                )
              }
              trend={trends.memory}
              samples={samples}
              max={100}
            />
            <Vital
              icon={ArrowDown}
              way="in"
              label={t("received")}
              help={networkHelp}
              value={bitRate(sample?.received_per_second, locale)}
              fact={peak(trends.received)}
              trend={trends.received}
              samples={samples}
            />
            <Vital
              icon={ArrowUp}
              way="out"
              label={t("sent")}
              help={networkHelp}
              value={bitRate(sample?.sent_per_second, locale)}
              fact={peak(trends.sent)}
              trend={trends.sent}
              samples={samples}
            />
          </dl>
        </div>
        {sample?.error && (
          <p className="mt-3 text-xs text-muted-foreground" role="status">
            {t("livePartial")}
          </p>
        )}
      </CardContent>
    </Card>
  );
}
