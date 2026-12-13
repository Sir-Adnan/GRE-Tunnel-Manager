// A connection's route as a short line with two stops: the entrance port and
// the destinations, joined by a wire (RouteWire) in the state's color. With
// `speed` the line also carries the live speed, in a capsule joined to it.
// Narrow spaces stack the stops on a vertical rail, wider ones lay them in a
// row (styles/route-line.css measures the space, not the device).
import { Fragment, useContext } from "react";
import { EthernetPort } from "lucide-react";
import { milliseconds } from "@/features/health/format";
import { gradeQuality } from "@/features/health/quality";
import type { HealthView } from "@/features/operations/types";
import type { Connection } from "@/lib/api";
import type { Tone } from "@/lib/connection-tone";
import { LocaleContext, useT } from "@/lib/i18n";
import { Destinations } from "./Destinations";
import { RoutePing, RouteSpeed } from "./RouteFigures";
import { RouteWire } from "./RouteWire";
import {
  answerTime,
  boundAddress,
  pingTone,
  portLabel,
  targetStates,
} from "./route-line";

const protocolName = (protocol: string) =>
  protocol === "both" ? "TCP+UDP" : protocol.toUpperCase();

export function RouteLine({
  connection,
  tone,
  health,
  speed,
  full,
}: {
  connection: Connection;
  tone: Tone;
  health?: HealthView;
  /** Carry the live speed; a table has its own column for it. */
  speed?: boolean;
  /** Every port, however many: for a panel about this one connection. */
  full?: boolean;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const states = targetStates(connection, health);
  const answer = answerTime(states);
  const quality = health?.owners.find(
    (o) => o.owner === connection.id,
  )?.quality;
  // Before the first hour is graded, the answer itself is the measure.
  const grade =
    answer == null
      ? undefined
      : gradeQuality(quality ?? { ping_ms: answer, loss: 0 })?.grade;
  const { shown, more } = portLabel(connection.ports, full ? Infinity : 11);
  const address = boundAddress(connection.bind);
  const ping = { answer, grade, tone: pingTone(states, grade) };
  return (
    <div className="route-line" data-tone={tone} data-speed={speed}>
      <div className="route-track">
        <span className="route-stop">
          <span className="route-end" aria-hidden>
            <EthernetPort />
          </span>
          <span className="route-text">
            <span className="sr-only">{t("listener")}: </span>
            <bdi
              dir="ltr"
              className="route-address route-port"
              title={more > 0 ? connection.ports : undefined}
            >
              {/* A long list of ports breaks after a comma, not inside a port. */}
              {shown.map((part, i) => (
                <Fragment key={i}>
                  {i > 0 && (
                    <>
                      ,<wbr />
                    </>
                  )}
                  {part}
                </Fragment>
              ))}
              {more > 0 && <small> +{more}</small>}
            </bdi>
            <span className="route-protocol">
              {protocolName(connection.protocol)}
            </span>
            <span className="route-scope" title={address}>
              {address ? (
                <bdi dir="ltr" className="font-mono">
                  {address}
                </bdi>
              ) : (
                t("routeAllIPs")
              )}
            </span>
          </span>
        </span>
        <span className="route-wire">
          <RouteWire tone={tone} id={connection.id} />
          {speed && <RouteSpeed id={connection.id} name={connection.name} />}
          <RoutePing {...ping} />
          {ping.tone && (
            <span className="sr-only">
              {t("routeAnswer")}:{" "}
              {ping.tone === "down"
                ? t("healthDown")
                : milliseconds(answer, locale)}
              {grade && ping.tone !== "down" && ` · ${t(`quality_${grade}`)}`}
            </span>
          )}
        </span>
        <Destinations
          connection={connection}
          states={states}
          ping={speed && <RoutePing {...ping} className="is-under" />}
        />
      </div>
    </div>
  );
}
