// The parts of a usage row, shared by the table and the phone cards: who it
// is, its speed now and what it moved this cycle.
import { useContext } from "react";
import { ArrowDown, ArrowUp } from "lucide-react";
import { EngineGlyph } from "@/components/shared";
import { groupIcons } from "@/components/group-icons";
import { groupOf } from "@/lib/connection-groups";
import { engineName, trafficBytes } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { cycleUsage } from "./accounting";
import type { UsageRow } from "./usage-row";
import { momentLabel } from "./usage-time";

/** The name opens the row's details; the whole row is its target. */
export function UsageIdentity({
  row,
  onOpen,
}: {
  row: UsageRow;
  onOpen: () => void;
}) {
  const group = groupOf(row.engine);
  const Icon = groupIcons[group];
  return (
    <div className="usage-identity">
      <span className="usage-glyph" aria-hidden>
        {group === "forward" ? (
          <EngineGlyph engine={row.engine} />
        ) : (
          <Icon className="size-4" />
        )}
      </span>
      <div className="min-w-0">
        <button type="button" className="usage-open" onClick={onOpen}>
          <bdi>{row.name}</bdi>
        </button>
        <p>
          <bdi>{engineName(row.engine)}</bdi>
          {row.port && (
            <>
              {" · "}
              <bdi dir="ltr">{row.port}</bdi>
            </>
          )}
          {row.policy?.label && (
            <>
              {" · "}
              <bdi>{row.policy.label}</bdi>
            </>
          )}
        </p>
      </div>
    </div>
  );
}

/** In place of a speed: the item is off, or was removed and last seen then. */
export function UsageStateNote({ row }: { row: UsageRow }) {
  const t = useT(),
    locale = useContext(LocaleContext);
  return (
    <div className="usage-state" data-state={row.state}>
      <span>{t(`usageState_${row.state}`)}</span>
      {row.state === "removed" && row.counter && (
        <small>
          {t("usageLastSeen").replace(
            "{time}",
            momentLabel(row.counter.updated, locale),
          )}
        </small>
      )}
    </div>
  );
}

/** The cycle total with its two directions, as text and as one split bar scaled to the busiest row. */
export function UsageCycle({ row, max }: { row: UsageRow; max: number }) {
  const t = useT(),
    locale = useContext(LocaleContext);
  if (!row.counter) return <span className="quota-none">—</span>;
  const v = cycleUsage(row.counter);
  return (
    <div className="usage-cycle">
      <p>
        <strong>
          <bdi dir="ltr">{trafficBytes(v.received + v.sent, locale)}</bdi>
        </strong>
        {(
          [
            ["received", ArrowDown],
            ["sent", ArrowUp],
          ] as const
        ).map(([key, Icon]) => (
          <span key={key} data-dir={key}>
            <Icon aria-hidden />
            <span className="sr-only">{t(key)} </span>
            <bdi dir="ltr">{trafficBytes(v[key], locale)}</bdi>
          </span>
        ))}
      </p>
      <span className="usage-split" aria-hidden>
        <i
          data-dir="received"
          style={{ inlineSize: `${(100 * v.received) / max}%` }}
        />
        <i data-dir="sent" style={{ inlineSize: `${(100 * v.sent) / max}%` }} />
      </span>
    </div>
  );
}
