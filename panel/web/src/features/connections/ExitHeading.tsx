// The heading of one exit server in the grouped connection list.
import { useContext } from "react";
import { House, Network, Server } from "lucide-react";
import { LiveRateBadge } from "@/features/traffic/live";
import type { ExitGroup } from "@/lib/exit-groups";
import { number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";

const icons = { server: Server, pool: Network, local: House };

export function ExitHeading({ group }: { group: ExitGroup }) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const Icon = icons[group.kind];
  const title = group.name ?? group.address ?? t(`exit_${group.kind}`);
  return (
    <div className="exit-heading" data-kind={group.kind}>
      <span className="exit-icon" aria-hidden>
        <Icon />
      </span>
      <div className="min-w-0">
        <h3>
          <bdi>{title}</bdi>
          <span className="list-group-count">
            <bdi dir="ltr">{number(group.items.length, locale)}</bdi>
          </span>
        </h3>
        {(group.name || group.tunnels.length > 0) && (
          <p>
            {group.name && <bdi dir="ltr">{group.address}</bdi>}
            {group.name && group.tunnels.length > 0 && " · "}
            {group.tunnels.length > 0 && (
              <>
                {t("exitThrough")} <bdi>{group.tunnels.join(", ")}</bdi>
              </>
            )}
          </p>
        )}
      </div>
      {/* With one connection its own row says the same speed. */}
      {group.items.length > 1 && (
        <LiveRateBadge id={group.items.map((c) => c.id)} />
      )}
    </div>
  );
}
