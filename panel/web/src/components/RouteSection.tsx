// One section of a list in route view: a GRE tunnel with the forwards that
// ride on it, or the direct items (lib/route-groups.ts). Same frame as the
// kind sections (ListGroup), so the two views read alike.
import type { ReactNode } from "react";
import { useContext, useId } from "react";
import { number } from "@/lib/format";
import type { Resource } from "@/lib/api";
import { LocaleContext, useT } from "@/lib/i18n";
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
  const id = useId();
  const Icon = groupIcons[tunnel ? "gre" : "forward"];
  const note = !tunnel
    ? t("routeDirectNote")
    : riders
      ? t("routeRiders").replace("{n}", number(riders, locale))
      : t("routeNoRiders");
  return (
    <section
      className="list-group route-section"
      data-group={tunnel ? "gre" : "forward"}
      aria-labelledby={id}
    >
      <header className="list-group-head">
        <span className="list-group-icon" aria-hidden>
          <Icon />
        </span>
        <div className="list-group-text">
          <h3 id={id}>
            {tunnel ? <bdi>{tunnel.name}</bdi> : t("routeDirect")}
            {/* A tunnel says how many ride on it in its note; direct items get a count. */}
            {!tunnel && (
              <span className="list-group-count">
                <bdi dir="ltr">{number(riders, locale)}</bdi>
              </span>
            )}
          </h3>
          <p>
            {tunnel?.remote && (
              <>
                <bdi dir="ltr" className="route-section-path">
                  {tunnel.bind ?? "?"} → {tunnel.remote}
                </bdi>
                {" · "}
              </>
            )}
            {note}
          </p>
        </div>
        {meta && <div className="list-group-meta">{meta}</div>}
      </header>
      {children}
    </section>
  );
}
