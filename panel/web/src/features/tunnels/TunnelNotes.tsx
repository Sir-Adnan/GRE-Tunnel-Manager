// The small facts under a tunnel: its MTU and options, the connections that
// ride on it and, first, whatever needs attention.
import { useContext } from "react";
import {
  CornerDownLeft,
  Link2,
  MapPinOff,
  PackageOpen,
  PowerOff,
  type LucideIcon,
} from "lucide-react";
import { number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import type { TunnelNote } from "./model";

const icons: Record<TunnelNote["key"], LucideIcon> = {
  tunnelAddressGone: MapPinOff,
  tunnelNoBoot: PowerOff,
  greReturnRouteOn: CornerDownLeft,
  greFouOn: PackageOpen,
  tunnelRiders: Link2,
};

export function TunnelNotes({ notes }: { notes: TunnelNote[] }) {
  const t = useT(),
    locale = useContext(LocaleContext);
  if (!notes.length) return null;
  return (
    <span className="conn-badges">
      {notes.map(({ key, value, tone }) => {
        const Icon = icons[key];
        return (
          <span
            key={key}
            className="conn-badge"
            data-tone={tone}
            title={t(`${key}Title`)}
          >
            <Icon aria-hidden />
            {key === "tunnelRiders" ? (
              t(key).replace("{n}", number(Number(value), locale))
            ) : key === "greFouOn" ? (
              <bdi dir="ltr">UDP {value}</bdi>
            ) : (
              t(key)
            )}
          </span>
        );
      })}
    </span>
  );
}
