// A connection kind's icon, name and count, for a header row inside a table.
import { useContext } from "react";
import { number } from "@/lib/format";
import type { ConnectionGroup } from "@/lib/connection-groups";
import { LocaleContext, useT } from "@/lib/i18n";
import { groupIcons } from "./group-icons";

export function GroupLabel({
  group,
  count,
}: {
  group: ConnectionGroup;
  count: number;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const Icon = groupIcons[group];
  return (
    <span className="group-label" data-group={group}>
      <Icon aria-hidden />
      {t(`group_${group}`)}
      <span className="list-group-count">
        <bdi dir="ltr">{number(count, locale)}</bdi>
      </span>
    </span>
  );
}
