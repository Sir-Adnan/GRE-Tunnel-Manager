// Short blocks about one connection or tunnel in its details dialog: how its
// last minute went, its health and its usage. Each leads to its own page.
import { useContext, type ReactNode } from "react";
import { Activity, ChevronRight, Gauge, HeartPulse } from "lucide-react";
import { Figure } from "@/components/Figure";
import { Sparkline } from "@/components/Sparkline";
import type { Metrics } from "@/lib/api";
import { bitRate, trafficBytes } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { StatusPill, UptimeBars } from "@/features/health/Indicators";
import { percent, stamp } from "@/features/health/format";
import { QualityFigures } from "@/features/health/QualityPill";
import { useLoaded } from "@/features/operations/hooks";
import type { HealthView } from "@/features/operations/types";
import { cycleUsage } from "@/features/traffic/accounting";
import { QuotaStatus } from "@/features/traffic/QuotaStatus";
import { average, peak } from "@/features/traffic/live-chart";
import { useLive } from "@/features/traffic/use-live";

type Navigate = (page: string, params?: Record<string, string>) => void;

export function PulseBlock({
  icon,
  title,
  onOpen,
  children,
}: {
  icon: ReactNode;
  title: string;
  onOpen: () => void;
  children: ReactNode;
}) {
  return (
    <section className="pulse-block">
      <h3>
        <button type="button" onClick={onOpen}>
          {icon}
          {title}
          <ChevronRight aria-hidden className="rtl:rotate-180" />
        </button>
      </h3>
      {children}
    </section>
  );
}

const usagePage = (navigate: Navigate, id: string) => () =>
  navigate("traffic", { tab: "details", resource: id });

export function SpeedBlock({
  id,
  navigate,
}: {
  id: string;
  navigate: Navigate;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const live = useLive();
  const rate = live.rates[id];
  const trend = live.trends[id] ?? [];
  return (
    <PulseBlock
      icon={<Gauge />}
      title={t("pulseSpeedMinute")}
      onOpen={usagePage(navigate, id)}
    >
      {live.ready && rate ? (
        <div className="pulse-speed">
          <dl>
            {(
              [
                ["latMean", average(trend)],
                ["latPeak", peak(trend)],
              ] as const
            ).map(([key, value]) => (
              <div key={key} title={t("livePeakHelp")}>
                <dt>{t(key)}</dt>
                <dd>
                  <Figure>{bitRate(value, locale)}</Figure>
                </dd>
              </div>
            ))}
          </dl>
          <Sparkline values={trend} whole />
        </div>
      ) : (
        <p className="pulse-note">
          {t(
            live.enabled === false
              ? "pulseSpeedOff"
              : live.ready
                ? "pulseSpeedNone"
                : "liveMeasuring",
          )}
        </p>
      )}
    </PulseBlock>
  );
}

export function HealthBlock({
  id,
  health,
  navigate,
}: {
  id: string;
  health?: HealthView;
  navigate: Navigate;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const owner = health?.owners.find((o) => o.owner === id);
  const base = Math.floor((owner ? Date.parse(health!.time) : 0) / 3_600_000);
  return (
    <PulseBlock
      icon={<HeartPulse />}
      title={t("health")}
      onOpen={() => navigate("health")}
    >
      {owner ? (
        <>
          <div className="pulse-health">
            <StatusPill status={owner.status} />
            <QualityFigures quality={owner.quality} />
          </div>
          <UptimeBars
            className="health-hours"
            live
            cells={owner.hours}
            label={t("healthLast24h")}
            cellLabel={(i) =>
              stamp(
                (base - owner.hours.length + 1 + i) * 3_600_000,
                locale,
                health?.timezone,
                false,
              )
            }
          />
          <p className="pulse-note">
            {t("healthLast24h")}:{" "}
            <bdi dir="ltr">
              {owner.uptime_24h == null
                ? "—"
                : percent(owner.uptime_24h, locale)}
            </bdi>
          </p>
        </>
      ) : (
        <p className="pulse-note">{t("pulseHealthOff")}</p>
      )}
    </PulseBlock>
  );
}

export function UsageBlock({
  id,
  navigate,
}: {
  id: string;
  navigate: Navigate;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { value: metrics } = useLoaded<Metrics>("metrics", () => 60);
  const counter = metrics?.counters[id];
  const usage = counter && cycleUsage(counter);
  const policy = metrics?.policies?.[id];
  return (
    <PulseBlock
      icon={<Activity />}
      title={t("pulseUsage")}
      onOpen={usagePage(navigate, id)}
    >
      {usage ? (
        policy?.limit ? (
          <QuotaStatus
            counter={counter}
            policy={policy}
            blocked={metrics?.blocked?.[id]}
            forecast={metrics?.forecasts?.[id]}
          />
        ) : (
          <p className="pulse-usage">
            <strong>
              <bdi dir="ltr">
                {trafficBytes(usage.received + usage.sent, locale)}
              </bdi>
            </strong>
            <span>{t("cycleTotals")}</span>
            <span>{t("noQuota")}</span>
          </p>
        )
      ) : (
        <p className="pulse-note">{t("pulseUsageOff")}</p>
      )}
    </PulseBlock>
  );
}
