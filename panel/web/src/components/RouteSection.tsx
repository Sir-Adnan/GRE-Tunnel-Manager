// One section of a list in route view: a GRE tunnel with the forwards that
// ride on it, or the direct items (lib/route-groups.ts).
import type { ReactNode } from "react";
import { useContext } from "react";
import { number } from "@/lib/format";
import type { Resource } from "@/lib/api";
import { LocaleContext, useT } from "@/lib/i18n";
import { GroupSection } from "./GroupSection";
import { groupIcons } from "./group-icons";

export function RouteSection({
  tunnel,
  riders,
  meta,
  children,
}: {
  /** The tunnel; none means the direct section. */
  tunnel?: Resource;
  /** How many forwards ride on the tunnel (or direct items). */
  riders: number;
  meta?: ReactNode;
  children: ReactNode;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const Icon = groupIcons[tunnel ? "gre" : "forward"];
  const note = !tunnel
    ? t("routeDirectNote")
    : riders
      ? t("routeRiders").replace("{n}", number(riders, locale))
      : t("routeNoRiders");
  return (
    <GroupSection
      className="route-section"
      icon={<Icon />}
      tone={tunnel ? "gre" : "forward"}
      title={tunnel ? <bdi>{tunnel.name}</bdi> : t("routeDirect")}
      // A tunnel says how many ride on it in its note; direct items get a count.
      count={tunnel ? undefined : riders}
      note={
        <>
          {tunnel?.remote && (
            <>
              <bdi dir="ltr" className="route-section-path">
                {tunnel.bind ?? "?"} → {tunnel.remote}
              </bdi>
              {" · "}
            </>
          )}
          {note}
        </>
      }
      meta={meta}
    >
      {children}
    </GroupSection>
  );
}
