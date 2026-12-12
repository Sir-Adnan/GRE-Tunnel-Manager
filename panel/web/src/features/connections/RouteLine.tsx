// A connection's route as a short line with two stops: the entrance port and
// the destinations, joined by a wire. The wire carries the connection's state,
// and its packets move only while a real rate is measured, faster as it grows:
// received ones toward the destination, sent ones back to the user. With
// `speed` the line also carries the live speed, in a capsule joined to it.
// Narrow spaces stack the stops on a vertical rail, wider ones lay them in a
// row (styles/route-line.css measures the space, not the device).
import { Fragment, useContext, type CSSProperties } from "react";
import { EthernetPort, X } from "lucide-react";
import { milliseconds } from "@/features/health/format";
import { gradeQuality } from "@/features/health/quality";
import type { HealthView } from "@/features/operations/types";
import { useLive } from "@/features/traffic/use-live";
import type { Connection } from "@/lib/api";
import type { Tone } from "@/lib/connection-tone";
import { LocaleContext, useT } from "@/lib/i18n";
import { packetSeconds } from "@/lib/packet-flow";
import { Destinations } from "./Destinations";
import { RoutePing, RouteSpeed } from "./RouteFigures";
import { answerTime, entranceText, pingTone, targetStates } from "./route-line";

const protocolName = (protocol: string) =>
  protocol === "both" ? "TCP+UDP" : protocol.toUpperCase();

/** The line itself: hidden from readers, because the text says the same. */
function Wire({ tone, id }: { tone: Tone; id: string }) {
  const { ready, rates } = useLive();
  const rate = ready && tone !== "problem" ? rates[id] : undefined;
  const packets = [
    { way: "in", seconds: rate && packetSeconds(rate.received) },
    { way: "out", seconds: rate && packetSeconds(rate.sent) },
  ];
  return (
    <span className="route-rail" aria-hidden>
      {packets.map(
        ({ way, seconds }) =>
          seconds && (
            <i
              key={way}
              className="route-packet"
              data-way={way}
              style={{ "--flow": `${seconds}s` } as CSSProperties}
            />
          ),
      )}
      {tone === "problem" && <X className="route-cut" />}
    </span>
  );
}

export function RouteLine({
  connection,
  tone,
  health,
  speed,
}: {
  connection: Connection;
  tone: Tone;
  health?: HealthView;
  /** Carry the live speed; a table has its own column for it. */
  speed?: boolean;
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
            <bdi dir="ltr" className="route-address">
              {/* A long list of ports breaks after a comma, not inside a port. */}
              {entranceText(connection)
                .split(",")
                .map((part, i) => (
                  <Fragment key={i}>
                    {i > 0 && (
                      <>
                        ,<wbr />
                      </>
                    )}
                    {part}
                  </Fragment>
                ))}
            </bdi>
            <span className="route-protocol">
              {protocolName(connection.protocol)}
            </span>
          </span>
        </span>
        <span className="route-wire">
          <Wire tone={tone} id={connection.id} />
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
