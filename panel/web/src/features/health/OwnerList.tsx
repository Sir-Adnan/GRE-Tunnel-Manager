import { useContext, useEffect, useRef, useState } from "react";
import { ChevronDown, Stethoscope } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { EngineGlyph } from "@/components/shared";
import { engineName } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import type {
  FailoverStatus,
  HealthOwner,
  HealthTarget,
} from "@/features/operations/types";
import { StatusPill, Sparkline, UptimeBars } from "./Indicators";
import { DiagnoseDialog } from "@/features/diagnose/DiagnoseDialog";
import { FailoverNotice, MTUTest, QualityTest } from "./TunnelTools";
import type { FarSideCheck } from "./farSide";
import { FlowDistribution } from "./FlowDistribution";
import { LatencyHistory } from "./LatencyHistory";
import { DailyPattern } from "./DailyPattern";
import { QualityFigures, QualityPill } from "./QualityPill";
import { TimeAxis } from "./TimeAxis";
import { barTime, type HealthSpan } from "./timeline";
import { useFlip } from "@/lib/use-flip";
import { dayLabel, milliseconds, percent, stamp, uptimeTone } from "./format";

const activityKeys = {
  both: "probeBoth",
  one: "probeOne",
  idle: "probeIdle",
  unknown: "probeUnknown",
} as const;
const kindKey = {
  tls: "probeTLS",
  http: "probeHTTP",
  https: "probeHTTPS",
  passive: "probePassive",
  tcp: "healthKindTcp",
  icmp: "healthKindIcmp",
  service: "healthKindService",
  link: "healthKindLink",
} as const;

function endpoint(target: HealthTarget) {
  if (target.kind === "service") return target.unit ?? "";
  // A reverse tunnel's own connection: who is on the other end of it.
  if (target.kind === "link")
    return `${target.peer ?? target.address ?? ""}:${target.port ?? ""}`;
  if (!target.port) return target.address ?? "";
  return target.address?.includes(":")
    ? `[${target.address}]:${target.port}`
    : `${target.address}:${target.port}`;
}

function UptimeTriple({ owner }: { owner: HealthOwner }) {
  const t = useT();
  const locale = useContext(LocaleContext);
  return (
    <dl className="uptime-triple">
      {(
        [
          ["healthWindow24h", owner.uptime_24h],
          ["healthWindow7d", owner.uptime_7d],
          ["healthWindow30d", owner.uptime_30d],
        ] as const
      ).map(([key, value]) => (
        <div key={key}>
          <dt>{t(key)}</dt>
          <dd data-tone={uptimeTone(value)}>
            <bdi dir="ltr">{percent(value, locale)}</bdi>
          </dd>
        </div>
      ))}
    </dl>
  );
}

function Targets({
  owner,
  timezone,
  failover,
  endpoints,
}: {
  owner: HealthOwner;
  timezone: string;
  failover?: FailoverStatus;
  endpoints: string[];
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const [diagnosing, setDiagnosing] = useState(false);
  const diagnosable = owner.engine === "gre" || /^F[0-9]{6}$/.test(owner.owner);
  return (
    <div className="health-detail">
      {diagnosable && (
        <div className="health-detail-actions">
          <Button
            variant={owner.status === "down" ? "default" : "outline"}
            size="sm"
            onClick={() => setDiagnosing(true)}
          >
            <Stethoscope data-icon="inline-start" />
            {t("diagOpen")}
          </Button>
          <DiagnoseDialog
            key={String(diagnosing)}
            owner={diagnosing ? owner.owner : undefined}
            name={owner.name}
            onClose={() => setDiagnosing(false)}
          />
        </div>
      )}
      {owner.engine === "gre" &&
        owner.targets.some((t) => t.kind === "service" && t.status === "up") &&
        owner.targets.some((t) => t.kind === "icmp" && t.status === "down") && (
          <p className="rounded-lg bg-muted p-3 text-xs leading-6">
            {t("greEchoMissing")}
          </p>
        )}
      <FailoverNotice
        status={failover}
        endpoints={endpoints}
        timezone={timezone}
      />
      <div className="health-facts">
        <UptimeTriple owner={owner} />
        {owner.quality && <QualityFigures quality={owner.quality} />}
      </div>
      {owner.targets.some((target) => target.kind !== "service") && (
        <>
          <LatencyHistory owner={owner.owner} timezone={timezone} />
          <DailyPattern owner={owner.owner} />
        </>
      )}
      <ul className="health-targets">
        {owner.targets.map((target) => (
          <li key={target.key}>
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              <StatusPill status={target.status} />
              {target.recovery?.held && (
                <span className="failover-chip">
                  {target.return_after
                    ? t("healthReturnAfter").replace(
                        "{t}",
                        stamp(target.return_after, locale, timezone),
                      )
                    : t("healthWaitProbe")}
                </span>
              )}
              <Badge variant="outline">{t(kindKey[target.kind])}</Badge>
              {target.activity && (
                <Badge variant="secondary">
                  {t(activityKeys[target.activity])}
                </Badge>
              )}
              {target.server_name && (
                <bdi className="truncate text-caption" dir="ltr">
                  {target.server_name}
                </bdi>
              )}
              <code className="truncate text-xs" dir="ltr">
                {endpoint(target)}
              </code>
              {target.via === "haproxy" && (
                <Badge variant="secondary" title={t("healthViaHaproxyHelp")}>
                  {t("healthViaHaproxy")}
                </Badge>
              )}
              {target.backup && (
                <Badge variant="outline">{t("healthBackup")}</Badge>
              )}
            </div>
            <div className="health-target-metrics">
              {target.kind !== "service" && (
                <Sparkline
                  points={target.recent}
                  label={`${t("healthRecentChecks")} · ${endpoint(target)}`}
                />
              )}
              <span className="tabular-nums">
                <bdi dir="ltr">
                  {target.kind === "service"
                    ? ""
                    : milliseconds(target.rtt_ms, locale)}
                </bdi>
              </span>
              <span
                className="tabular-nums"
                data-tone={uptimeTone(target.uptime_24h)}
              >
                <bdi dir="ltr">{percent(target.uptime_24h, locale)}</bdi>
              </span>
            </div>
            {(target.loss_24h || target.sessions !== undefined) && (
              <p className="flex flex-wrap gap-x-3 text-xs text-muted-foreground">
                {Boolean(target.loss_24h) && (
                  <span>
                    {t("healthLoss").replace("{v}", "")}
                    <bdi dir="ltr">{percent(target.loss_24h, locale)}</bdi>
                  </span>
                )}
                {target.sessions !== undefined && (
                  <span>
                    {t("healthSessions").replace(
                      "{n}",
                      String(target.sessions),
                    )}
                  </span>
                )}
              </p>
            )}
            <p className="text-xs text-muted-foreground">
              {target.error
                ? t(`reason_${target.error}`).replace(/^reason_/, "")
                : t("healthSince").replace(
                    "{t}",
                    stamp(target.since, locale, timezone),
                  )}
            </p>
          </li>
        ))}
      </ul>
      {owner.engine === "nftables" && (
        <FlowDistribution key={owner.owner} owner={owner.owner} />
      )}
      {owner.engine === "gre" && <QualityTest owner={owner.owner} />}
      {owner.engine === "gre" && <MTUTest owner={owner.owner} />}
    </div>
  );
}

/** Status board: one row per path on a shared time axis; its checks, latency
 * history and busy hours on expand. Rows glide when their order changes. */
export function OwnerList({
  owners,
  time,
  timezone,
  failover,
  farSide = {},
  endpoints,
  span = "24h",
  open,
  onOpen,
}: {
  owners: HealthOwner[];
  span?: HealthSpan;
  /** The opened row, shared by every section of the page. */
  open?: string;
  onOpen: (owner?: string) => void;
  time: string;
  timezone: string;
  failover: Record<string, FailoverStatus>;
  endpoints: Record<string, string[]>;
  /** Checks from the far end of GRE tunnels, reported by Nodes. */
  farSide?: Record<string, FarSideCheck>;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const list = useRef<HTMLUListElement>(null);
  useFlip(list, owners.map((o) => o.owner).join());
  const cells = (owner: HealthOwner) =>
    span === "24h" ? owner.hours : owner.days;
  const count = owners.length ? cells(owners[0]).length : 0;
  const rowRef = useRef<HTMLLIElement>(null);
  // Opened from a problem card or the dashboard: bring the row into view.
  useEffect(() => {
    rowRef.current?.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }, [open]);
  return (
    <ul className="health-list" ref={list}>
      <li className="health-axis-row" role="presentation">
        <TimeAxis span={span} time={time} timezone={timezone} count={count} />
      </li>
      {owners.map((owner) => {
        const expanded = open === owner.owner;
        const uptime = span === "24h" ? owner.uptime_24h : owner.uptime_30d;
        return (
          <li
            key={owner.owner}
            ref={expanded ? rowRef : undefined}
            data-flip={owner.owner}
            className="health-row"
            data-status={owner.status}
          >
            <div className="health-row-main">
              <div className="health-name">
                <span className="engine-icon">
                  <EngineGlyph engine={owner.engine} />
                </span>
                <div className="flex min-w-0 flex-col gap-1">
                  <strong className="truncate text-sm font-medium">
                    <bdi>{owner.name}</bdi>
                  </strong>
                  <span className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                    <StatusPill status={owner.status} />
                    <span>{engineName(owner.engine)}</span>
                    {Boolean(failover[owner.owner]?.excluded.length) && (
                      <span className="failover-chip">
                        {t("healthFailover")}
                      </span>
                    )}
                    {farSide[owner.owner] && (
                      <span
                        className="far-chip"
                        data-ok={farSide[owner.owner].ok}
                        title={t("farSideChipTitle")
                          .replace("{node}", farSide[owner.owner].node)
                          .replace(
                            "{t}",
                            stamp(farSide[owner.owner].seen, locale, timezone),
                          )}
                      >
                        {farSide[owner.owner].ok
                          ? t("farSideChipOk").replace(
                              "{ms}",
                              milliseconds(farSide[owner.owner].rtt_ms, locale),
                            )
                          : t("farSideChipBad")}
                      </span>
                    )}
                  </span>
                </div>
              </div>
              <div className="health-latency">
                <QualityPill quality={owner.quality} />
                <strong className="tabular-nums">
                  <bdi dir="ltr">
                    {milliseconds(
                      owner.quality?.ping_ms ?? owner.latency_ms,
                      locale,
                    )}
                  </bdi>
                </strong>
              </div>
              <UptimeBars
                className={
                  span === "24h" ? "health-hours" : "health-hours is-days"
                }
                live
                cells={cells(owner)}
                stamp={(i) => barTime(span, time, count, i)}
                label={`${span === "24h" ? t("healthLast24h") : t("healthLast30d").replace("{n}", String(count))} · ${owner.name}`}
                cellLabel={(i) => {
                  const at = barTime(span, time, count, i);
                  return span === "24h"
                    ? stamp(at, locale, timezone, false)
                    : dayLabel(at, locale, timezone);
                }}
              />
              <span className="health-uptime" data-tone={uptimeTone(uptime)}>
                <small>{t("healthUptime")}</small>
                <bdi dir="ltr">{percent(uptime, locale)}</bdi>
              </span>
              <Button
                variant="ghost"
                size="sm"
                className="health-expand"
                aria-expanded={expanded}
                aria-label={t(
                  expanded ? "healthHideChecks" : "healthShowChecks",
                )}
                onClick={() => onOpen(expanded ? undefined : owner.owner)}
              >
                <span className="text-xs">
                  {t("healthDestinations")} ·{" "}
                  <bdi dir="ltr">{owner.targets.length}</bdi>
                </span>
                <ChevronDown
                  data-icon="inline-end"
                  className={expanded ? "rotate-180" : ""}
                />
              </Button>
            </div>
            {expanded && (
              <Targets
                owner={owner}
                timezone={timezone}
                failover={failover[owner.owner]}
                endpoints={endpoints[owner.owner] ?? []}
              />
            )}
          </li>
        );
      })}
    </ul>
  );
}
