// One section of a list split by connection kind (forwards, GRE tunnels,
// reverse tunnels, removed).
import type { ReactNode } from "react";
import { useContext, useId } from "react";
import { number } from "@/lib/format";
import type { ConnectionGroup } from "@/lib/connection-groups";
import { LocaleContext, useT } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import { groupIcons } from "./group-icons";

export function ListGroup({
  group,
  count,
  meta,
  children,
  className,
}: {
  group: ConnectionGroup;
  count: number;
  /** Right-hand summary: uptime, totals, a toggle. */
  meta?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const id = useId();
  const Icon = groupIcons[group];
  return (
    <section
      className={cn("list-group", className)}
      data-group={group}
      aria-labelledby={id}
    >
      <header className="list-group-head">
        <span className="list-group-icon" aria-hidden>
          <Icon />
        </span>
        <div className="list-group-text">
          <h3 id={id}>
            {t(`group_${group}`)}
            <span className="list-group-count">
              <bdi dir="ltr">{number(count, locale)}</bdi>
            </span>
          </h3>
          <p>{t(`groupNote_${group}`)}</p>
        </div>
        {meta && <div className="list-group-meta">{meta}</div>}
      </header>
      {children}
    </section>
  );
}
