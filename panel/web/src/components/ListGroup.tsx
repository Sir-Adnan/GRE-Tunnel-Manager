// One section of a list split by connection kind (forwards, GRE tunnels,
// reverse tunnels, removed).
import type { ReactNode } from "react";
import type { ConnectionGroup } from "@/lib/connection-groups";
import { useT } from "@/lib/i18n";
import { GroupSection } from "./GroupSection";
import { groupIcons } from "./group-icons";

export function ListGroup({
  group,
  ...rest
}: {
  group: ConnectionGroup;
  count: number;
  /** Right-hand summary: uptime, totals, a toggle. */
  meta?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  const t = useT();
  const Icon = groupIcons[group];
  return (
    <GroupSection
      icon={<Icon />}
      tone={group}
      title={t(`group_${group}`)}
      note={t(`groupNote_${group}`)}
      {...rest}
    />
  );
}
