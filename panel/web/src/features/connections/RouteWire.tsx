// The wire of a route line: it carries the state's color, and its packets move
// only while a real rate is measured, faster as it grows: received ones toward
// the destination, sent ones back to the user.
import type { CSSProperties } from "react";
import { X } from "lucide-react";
import { useLive } from "@/features/traffic/use-live";
import type { Tone } from "@/lib/connection-tone";
import { packetSeconds } from "@/lib/packet-flow";

/** Hidden from readers, because the text says the same. */
export function RouteWire({ tone, id }: { tone: Tone; id: string }) {
  const { ready, rates } = useLive();
  const rate =
    ready && tone !== "problem" && tone !== "off" ? rates[id] : undefined;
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
