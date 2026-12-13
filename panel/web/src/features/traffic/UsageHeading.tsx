// The heading of one usage section, in words that fit how the list is grouped.
import type { ReactNode } from "react";
import {
  Archive,
  CirclePower,
  House,
  Network,
  Power,
  Server,
  UserRound,
} from "lucide-react";
import { GroupSection } from "@/components/GroupSection";
import { ListGroup } from "@/components/ListGroup";
import { RouteSection } from "@/components/RouteSection";
import { useT } from "@/lib/i18n";
import type { UsageSection } from "./usage-groups";

const exits = { server: Server, pool: Network, local: House };
const states = { on: Power, off: CirclePower, removed: Archive };

export function UsageHeading({
  section: { title, head, rows },
  meta,
  children,
}: {
  section: UsageSection;
  meta: ReactNode;
  children: ReactNode;
}) {
  const t = useT();
  const shared = { meta, children, count: head.length + rows.length };
  switch (title.by) {
    case "kind":
      return <ListGroup group={title.kind} {...shared} />;
    case "route":
      return (
        <RouteSection tunnel={title.tunnel} riders={rows.length} meta={meta}>
          {children}
        </RouteSection>
      );
    case "state": {
      const Icon = states[title.state];
      return (
        <GroupSection
          icon={<Icon />}
          tone={title.state === "on" ? "forward" : "archived"}
          title={t(`usageState_${title.state}`)}
          note={t(`usageStateNote_${title.state}`)}
          {...shared}
        />
      );
    }
    case "customer":
      return (
        <GroupSection
          icon={
            title.label ? title.label.charAt(0).toUpperCase() : <UserRound />
          }
          tone={title.label ? "forward" : "archived"}
          title={
            title.label ? <bdi>{title.label}</bdi> : t("unassignedCustomer")
          }
          {...shared}
        />
      );
    case "exit": {
      const { kind, name, address } = title.exit;
      const Icon = exits[kind];
      return (
        <GroupSection
          icon={<Icon />}
          tone="forward"
          title={<bdi>{name ?? address ?? t(`exit_${kind}`)}</bdi>}
          note={name && <bdi dir="ltr">{address}</bdi>}
          {...shared}
        />
      );
    }
    case "none":
      return (
        <section className="list-group" aria-label={t("allUsage")}>
          {children}
        </section>
      );
  }
}
