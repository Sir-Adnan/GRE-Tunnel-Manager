// A tunnel's route: its two ends and the wire between them, in the same shape
// as a connection's route line (styles/route-line.css). The wire carries the
// tunnel's state and its measured answer time.
import { useContext } from "react";
import { EthernetPort, House, Server } from "lucide-react";
import { RoutePing, RouteSpeed } from "@/features/connections/RouteFigures";
import { RouteWire } from "@/features/connections/RouteWire";
import {
  answerTime,
  pingTone,
  type TargetState,
} from "@/features/connections/route-line";
import { milliseconds } from "@/features/health/format";
import { gradeQuality } from "@/features/health/quality";
import type { HealthOwner } from "@/features/operations/types";
import type { Tone } from "@/lib/connection-tone";
import { LocaleContext, useT } from "@/lib/i18n";
import type { TunnelEnd, TunnelRow } from "./model";

const icons = { port: EthernetPort, here: House, far: Server };

function End({ end, last }: { end: TunnelEnd; last?: boolean }) {
  const Icon = icons[end.icon];
  return (
    <span className={last ? "route-stop is-target" : "route-stop"}>
      <span className="route-end" aria-hidden>
        <Icon />
      </span>
      <span className="route-text">
        {end.words ? (
          <span className="route-address route-words">{end.main}</span>
        ) : (
          <bdi dir="ltr" className="route-address route-port">
            {end.main}
          </bdi>
        )}
        {end.protocol && (
          <span className="route-protocol">
            {end.protocol === "both" ? "TCP+UDP" : end.protocol.toUpperCase()}
          </span>
        )}
        <span className="route-scope">
          <bdi className="route-place">{end.place}</bdi>
          {end.detail && (
            <>
              <span aria-hidden>·</span>
              <bdi dir="ltr" className="route-detail">
                {end.detail}
              </bdi>
            </>
          )}
        </span>
      </span>
    </span>
  );
}

type Check = TargetState;

/** What this panel's own checks found on the way. */
const checksOf = (owner?: HealthOwner): Check[] =>
  (owner?.targets ?? [])
    .filter((x) => x.kind !== "service")
    .map((x) => ({
      status: x.status,
      ms: x.status === "down" ? undefined : x.rtt_ms,
    }));

/** Two ends and the wire between them; every tunnel list draws its rows so. */
export function RouteTrack({
  from,
  to,
  tone,
  id = "",
  name,
  owner,
  checks = checksOf(owner),
  speed,
}: {
  from: TunnelEnd;
  to: TunnelEnd;
  tone: Tone;
  /** This server's service, whose rate the wire and the speed show. */
  id?: string;
  name: string;
  owner?: HealthOwner;
  /** Checks made elsewhere, such as on the other server. */
  checks?: Check[];
  /** Carry the live speed; a table has its own column for it. */
  speed?: boolean;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const answer = answerTime(checks);
  const grade =
    answer == null
      ? undefined
      : gradeQuality(owner?.quality ?? { ping_ms: answer, loss: 0 })?.grade;
  const ping = { answer, grade, tone: pingTone(checks, grade) };
  return (
    <div
      className="route-line tunnel-route"
      data-tone={tone}
      data-speed={speed}
    >
      <div className="route-track">
        <End end={from} />
        <span className="route-wire">
          <RouteWire tone={tone} id={id} />
          {speed && <RouteSpeed id={id} name={name} />}
          <RoutePing {...ping} />
          {ping.tone && (
            <span className="sr-only">
              {t("healthLatency")}:{" "}
              {ping.tone === "down"
                ? t("healthDown")
                : milliseconds(answer, locale)}
            </span>
          )}
        </span>
        <End end={to} last />
      </div>
    </div>
  );
}

export function TunnelRoute({
  row: { resource, ...row },
  speed,
}: {
  row: TunnelRow;
  speed?: boolean;
}) {
  return (
    <RouteTrack {...row} id={resource.id} name={resource.name} speed={speed} />
  );
}
