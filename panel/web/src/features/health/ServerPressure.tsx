import { useContext } from "react";
import {
  Cpu,
  ArrowUpRight,
  Cable,
  Gauge,
  Lightbulb,
  TriangleAlert,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { HelpTip } from "@/components/help";
import { MetricStrip } from "@/components/MetricStrip";
import { routeURL } from "@/lib/navigation";
import { bitRate, number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import type { HostPressure, ServerLine } from "@/features/operations/types";
import { EventTotals } from "./EventTotals";
import { Meter } from "./Indicators";
import { duration, milliseconds, percent } from "./format";

function Row({
  label,
  value,
  text = false,
}: {
  label: string;
  value: string;
  text?: boolean;
}) {
  return (
    <div className="flex items-baseline justify-between gap-3 text-sm">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="font-medium tabular-nums">
        <bdi dir={text ? undefined : "ltr"}>{value}</bdi>
      </dd>
    </div>
  );
}

/** Conntrack and CPU pressure from /proc, linked to the Optimization page. */
export function ServerPressure({
  host,
  line,
}: {
  host?: HostPressure;
  line?: ServerLine;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  if (!host)
    return (
      <p className="rounded-lg border border-dashed p-6 text-center text-sm text-muted-foreground">
        {t("healthWaiting")}
      </p>
    );
  const pct = (v?: number) => (v == null ? "—" : `${number(v, locale, 1)}%`);
  const n = (v?: number) => (v == null ? "—" : number(v, locale));
  const event = (label: string, count: number) => ({
    label,
    value: <bdi dir="ltr">{host.conntrack_deltas_ready ? n(count) : "—"}</bdi>,
    highlight: host.conntrack_deltas_ready && count > 0,
  });
  const rate = (bps?: number) => bitRate(bps == null ? bps : bps / 8, locale);
  const network = host.network;
  const tuning = host.hints.filter(
    (h) => h.startsWith("conntrack") || h === "cpuSoftIRQ",
  );
  return (
    <div className="flex flex-col gap-5">
      <div className="grid min-w-0 gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <Gauge className="size-4 text-muted-foreground" />
              <CardTitle>{t("healthConntrack")}</CardTitle>
              <HelpTip>{t("healthConntrackHelp")}</HelpTip>
            </div>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-end justify-between gap-3">
              <span className="stat-value">
                <bdi dir="ltr">{pct(host.conntrack_percent)}</bdi>
              </span>
              <span className="text-xs text-muted-foreground tabular-nums">
                <bdi dir="ltr">
                  {n(host.conntrack_count)} / {n(host.conntrack_max)}
                </bdi>
              </span>
            </div>
            <Meter
              value={host.conntrack_percent}
              label={t("healthConntrack")}
            />
            {host.conntrack_percent != null && host.conntrack_percent >= 70 && (
              <p
                role="status"
                className={
                  host.conntrack_percent >= 90
                    ? "text-sm text-(--destructive-text)"
                    : "text-sm text-(--warning-text)"
                }
              >
                {t(
                  host.conntrack_percent >= 90
                    ? "capacityCritical"
                    : "capacityEarlyCT",
                )}{" "}
                · {t("capacityFree")}{" "}
                <bdi dir="ltr">
                  {host.conntrack_max != null && host.conntrack_count != null
                    ? n(Math.max(0, host.conntrack_max - host.conntrack_count))
                    : "—"}
                </bdi>
              </p>
            )}
            {host.conntrack_deltas_ready &&
              (host.conntrack_percent ?? 0) >= 90 &&
              (host.drops > 0 ||
                host.early_drops > 0 ||
                host.insert_failed > 0) && (
                <p
                  className="text-sm leading-relaxed text-(--warning-text)"
                  role="status"
                >
                  {t("paPressure")}
                </p>
              )}
            <dl className="flex flex-col gap-2">
              <Row
                label={t("healthBuckets")}
                value={n(host.conntrack_buckets)}
              />
              <Row
                text
                label={t("healthEstablished")}
                value={
                  host.tcp_established_timeout == null
                    ? "—"
                    : duration(host.tcp_established_timeout, locale)
                }
              />
            </dl>
            <div className="space-y-2">
              <p className="text-xs font-medium">{t("healthSinceLast")}</p>
              <MetricStrip
                label={t("healthSinceLast")}
                items={[
                  event(t("healthPacketDrops"), host.drops),
                  event(t("healthEarlyDrops"), host.early_drops),
                  event(t("healthInsertFailed"), host.insert_failed),
                ]}
              />
              {!host.conntrack_deltas_ready && (
                <p className="text-xs leading-relaxed text-muted-foreground">
                  {t("healthDeltasUnavailable")}
                </p>
              )}
            </div>
            {host.conntrack_cli && <EventTotals />}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <Cpu className="size-4 text-muted-foreground" />
              <CardTitle>{t("healthCpu")}</CardTitle>
              <HelpTip>{t("healthCpuHelp")}</HelpTip>
            </div>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            {(
              [
                ["cpuUsage", host.cpu_percent, 70, 90],
                ["healthSteal", host.steal_percent, 5, 10],
                ["healthSoftirq", host.softirq_percent, 15, 25],
                ["healthIowait", host.iowait_percent, 10, 25],
                ["vitalMemory", host.memory_percent, 80, 90],
                ["load_disk", host.disk_percent, 80, 90],
              ] as const
            ).map(([key, value, warn, danger]) => (
              <div key={key} className="flex flex-col gap-1.5">
                <div className="flex items-baseline justify-between text-sm">
                  <span className="text-muted-foreground">{t(key)}</span>
                  <span className="font-medium tabular-nums">
                    <bdi dir="ltr">{pct(value)}</bdi>
                  </span>
                </div>
                <Meter
                  value={value}
                  label={t(key)}
                  warn={warn}
                  danger={danger}
                />
              </div>
            ))}
            {network && (
              <div className="space-y-2">
                <div className="flex items-center gap-2 text-xs font-medium">
                  {t("capacityQueue")}
                  <HelpTip>{t("capacityQueueHelp")}</HelpTip>
                </div>
                <MetricStrip
                  label={t("capacityQueue")}
                  items={[
                    {
                      label:
                        network.core == null
                          ? t("capacityCore")
                          : t("capacityCore") + " " + network.core,
                      value: <bdi dir="ltr">{pct(network.peak_softirq)}</bdi>,
                      highlight: (network.peak_softirq ?? 0) >= 60,
                    },
                    {
                      label: t("capacityDrop"),
                      value: <bdi dir="ltr">{n(network.dropped)}</bdi>,
                      highlight: !!network.dropped,
                    },
                    {
                      label: t("capacityBudget"),
                      value: <bdi dir="ltr">{n(network.squeezed)}</bdi>,
                    },
                  ]}
                />
              </div>
            )}
          </CardContent>
        </Card>
      </div>
      {line && (
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <Cable className="size-4 text-muted-foreground" />
              <CardTitle>{t("lineTitle")}</CardTitle>
              <HelpTip>{t("lineHelp")}</HelpTip>
            </div>
          </CardHeader>
          <CardContent>
            <dl className="grid gap-x-10 gap-y-2 sm:grid-cols-2">
              <Row
                label={t("lineGatewayAddress")}
                value={line.gateway ?? "—"}
              />
              <Row
                text={line.loss == null}
                label={t("lineGatewayLoss")}
                value={
                  line.loss == null
                    ? t("lineSilent")
                    : percent(line.loss, locale)
                }
              />
              <Row
                label={t("lineGatewayPing")}
                value={milliseconds(line.ping_ms, locale)}
              />
              <Row label={t("linePeak")} value={rate(line.peak_bps)} />
              <Row
                label={`${t("lineAverage")} (${t("received")})`}
                value={rate(line.received_bps)}
              />
              <Row
                label={`${t("lineAverage")} (${t("sent")})`}
                value={rate(line.transmitted_bps)}
              />
            </dl>
          </CardContent>
        </Card>
      )}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <Lightbulb className="size-4 text-muted-foreground" />
            <CardTitle>{t("healthRecommendations")}</CardTitle>
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {host.hints.length === 0 && !line?.trouble ? (
            <p className="text-sm text-muted-foreground">
              {t("healthAllGood")}
            </p>
          ) : (
            <ul className="flex flex-col gap-2">
              {line?.trouble && (
                <li className="hint-row">
                  <TriangleAlert className="size-4 shrink-0" />
                  <span className="text-sm">
                    {t(`lineHint_${line.trouble}`)}
                  </span>
                </li>
              )}
              {host.hints.map((hint) => (
                <li key={hint} className="hint-row">
                  <TriangleAlert className="size-4 shrink-0" />
                  <span className="text-sm">{t(`hint_${hint}`)}</span>
                </li>
              ))}
            </ul>
          )}
          {tuning.length > 0 && (
            <div>
              <Button variant="outline" size="sm" asChild>
                <a href={routeURL("optimize")}>
                  {t("healthOpenOptimize")}
                  <ArrowUpRight data-icon="inline-end" />
                </a>
              </Button>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
