// The side panel's first view: speed, health, usage and protection of one
// connection, each as a short block that leads to its own page. The speed of
// now is on the route above; the block here says how the last minute went.
import { useContext, type ReactNode } from "react";
import {
  ChevronRight,
  Gauge,
  HeartPulse,
  Shield,
  Activity,
} from "lucide-react";
import { CopyButton } from "@/components/CopyButton";
import { Figure } from "@/components/Figure";
import { Sparkline } from "@/components/Sparkline";
import { Status } from "@/components/shared";
import { endpoint, type Connection, type Metrics } from "@/lib/api";
import { connectionStatus } from "@/lib/connection-filters";
import type { Tone } from "@/lib/connection-tone";
import { bitRate, trafficBytes } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { ConnectionBadges } from "@/features/check/ConnectionBadges";
import { connectionBadges } from "@/features/check/badges";
import type { FirewallStatus } from "@/features/firewall/model";
import { StatusPill, UptimeBars } from "@/features/health/Indicators";
import { percent, stamp } from "@/features/health/format";
import { QualityFigures } from "@/features/health/QualityPill";
import { useLoaded } from "@/features/operations/hooks";
import type { HealthView } from "@/features/operations/types";
import { cycleUsage } from "@/features/traffic/accounting";
import { QuotaStatus } from "@/features/traffic/QuotaStatus";
import { average, peak } from "@/features/traffic/live-chart";
import { useLive } from "@/features/traffic/use-live";

function Block({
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

export function ConnectionPulse({
  row,
  tone,
  health,
  firewall,
  navigate,
}: {
  row: Connection;
  tone: Tone;
  health?: HealthView;
  firewall?: FirewallStatus;
  navigate: (page: string, params?: Record<string, string>) => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const live = useLive();
  const { value: metrics } = useLoaded<Metrics>("metrics", () => 60);
  const rate = live.rates[row.id];
  const trend = live.trends[row.id] ?? [];
  const owner = health?.owners.find((o) => o.owner === row.id);
  const counter = metrics?.counters[row.id];
  const usage = counter && cycleUsage(counter);
  const policy = metrics?.policies?.[row.id];
  const guarded = connectionBadges(row, firewall).some((b) => b.firewall);
  const openTraffic = () =>
    navigate("traffic", { tab: "details", resource: row.id });
  const base = Math.floor((owner ? Date.parse(health!.time) : 0) / 3_600_000);
  return (
    <div className="pulse">
      <Block
        icon={<Gauge />}
        title={t("pulseSpeedMinute")}
        onOpen={openTraffic}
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
      </Block>
      <Block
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
      </Block>
      <Block icon={<Activity />} title={t("pulseUsage")} onOpen={openTraffic}>
        {usage ? (
          policy?.limit ? (
            <QuotaStatus
              counter={counter}
              policy={policy}
              blocked={metrics?.blocked?.[row.id]}
              forecast={metrics?.forecasts?.[row.id]}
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
      </Block>
      <Block
        icon={<Shield />}
        title={t("firewall")}
        onOpen={() => navigate("firewall", { connection: row.id })}
      >
        <ConnectionBadges row={row} firewall={firewall} />
        {!guarded && (
          <p className="pulse-note">
            {t(firewall ? "pulseFirewallOpen" : "pulseFirewallUnknown")}
          </p>
        )}
      </Block>
      <dl className="pulse-facts">
        <div>
          <dt>{t("status")}</dt>
          <dd>
            <Status value={connectionStatus(row)} tone={tone} />
          </dd>
        </div>
        <div>
          <dt>{t("protocol")}</dt>
          <dd>
            <bdi>{row.protocol.toUpperCase()}</bdi>
          </dd>
        </div>
        <div>
          <dt>{t("strategy")}</dt>
          <dd>{t(row.strategy)}</dd>
        </div>
        <div className="col-span-2">
          <dt>{t("listener")}</dt>
          <dd>
            <CopyButton
              variant="ghost"
              size="sm"
              dir="ltr"
              className="-mx-2 h-auto max-w-full min-w-0 text-start font-mono [overflow-wrap:anywhere] whitespace-normal"
              text={endpoint(row.bind, row.ports)}
              label={endpoint(row.bind, row.ports)}
            />
          </dd>
        </div>
      </dl>
    </div>
  );
}
