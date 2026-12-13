// The frame of one section in a grouped list: an icon, a title with a count,
// one quiet line and a summary at the end. ListGroup (by kind), RouteSection
// (by GRE tunnel) and the usage list's groups all read alike through it.
import { useContext, useId, type ReactNode } from "react";
import { number } from "@/lib/format";
import { LocaleContext } from "@/lib/i18n";
import { cn } from "@/lib/utils";

export function GroupSection({
  icon,
  tone,
  title,
  count,
  note,
  meta,
  children,
  className,
}: {
  icon: ReactNode;
  /** "archived" is the quiet icon; a kind's name keeps the usual one. */
  tone?: string;
  title: ReactNode;
  count?: number;
  note?: ReactNode;
  /** Right-hand summary: uptime, totals, a toggle. */
  meta?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  const locale = useContext(LocaleContext);
  const id = useId();
  return (
    <section
      className={cn("list-group", className)}
      data-group={tone}
      aria-labelledby={id}
    >
      <header className="list-group-head">
        <span className="list-group-icon" aria-hidden>
          {icon}
        </span>
        <div className="list-group-text">
          <h3 id={id}>
            {title}
            {count !== undefined && (
              <span className="list-group-count">
                <bdi dir="ltr">{number(count, locale)}</bdi>
              </span>
            )}
          </h3>
          {note && <p>{note}</p>}
        </div>
        {meta && <div className="list-group-meta">{meta}</div>}
      </header>
      {children}
    </section>
  );
}
