// What a link shows in every form it takes (row, card, details): its route
// between two named servers, and the small facts that need attention.
import {
  CloudOff,
  Gauge,
  MapPinOff,
  PowerOff,
  Split,
  Unplug,
  type LucideIcon,
} from "lucide-react";
import { RouteTrack } from "@/features/tunnels/TunnelRoute";
import { useT } from "@/lib/i18n";
import {
  linkEnds,
  linkProbe,
  localEnd,
  type LinkNote,
  type LinkRow,
} from "./link-model";

const icons: Record<LinkNote["key"], LucideIcon> = {
  linkMissing: Unplug,
  linkOneOff: Split,
  linkMtuDiffers: Gauge,
  linkAddressGone: MapPinOff,
  linkServerOffline: CloudOff,
  tunnelNoBoot: PowerOff,
};

export function LinkNotes({ notes }: { notes: LinkNote[] }) {
  const t = useT();
  if (!notes.length) return null;
  return (
    <span className="conn-badges">
      {notes.map(({ key, value = "", tone }) => {
        const Icon = icons[key];
        const text = t(key).replace("{v}", value);
        return (
          <span
            key={key}
            className="conn-badge"
            data-tone={tone}
            title={t(`${key}Title`).replace("{v}", value)}
          >
            <Icon aria-hidden />
            <span className="truncate">{text}</span>
          </span>
        );
      })}
    </span>
  );
}

export function LinkRoute({
  row: { link, tone, owner },
  speed,
}: {
  row: LinkRow;
  speed?: boolean;
}) {
  // Without an end here, the two servers' own checks tell the answer time.
  const probe = linkProbe(link);
  const own = owner?.targets.some((x) => x.kind !== "service");
  return (
    <RouteTrack
      {...linkEnds(link)}
      tone={tone}
      id={localEnd(link)?.id}
      name={link.name}
      owner={owner}
      speed={speed}
      {...(!own && probe
        ? { checks: [{ status: probe.ok ? "up" : "down", ms: probe.rtt_ms }] }
        : {})}
    />
  );
}
