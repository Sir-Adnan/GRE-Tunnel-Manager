// One connection as a card (phones and narrow panes): who it is with its
// switch, the route with its named figures, then badges and the everyday
// actions. The toolbar's "Select" turns every card into a selectable one. A long press is left to
// the browser, so addresses and names can be selected and copied; reordering
// has its own list (components/ReorderList), so no card carries a drag handle.
import type { ReactNode } from "react";
import { Checkbox } from "@/components/ui/checkbox";
import { EngineGlyph, Status } from "@/components/shared";
import { SwipeActions, type SwipeAction } from "@/components/SwipeActions";
import { engineName } from "@/lib/format";
import { useT } from "@/lib/i18n";
import type { Connection } from "@/lib/api";
import type { Tone } from "@/lib/connection-tone";
import type { HealthView } from "@/features/operations/types";
import { RouteLine } from "./RouteLine";
import { StatusChip } from "./StatusChip";

export function ConnectionCard({
  row,
  tone,
  status,
  health,
  badges,
  power,
  actions,
  swipe,
  selecting,
  selected,
  onSelectedChange,
  onOpen,
}: {
  row: Connection;
  tone: Tone;
  status: string;
  health?: HealthView;
  badges: ReactNode;
  /** The on/off switch. */
  power: ReactNode;
  /** Edit, details and the menu, across the foot. */
  actions: ReactNode;
  swipe: { start: SwipeAction[]; end: SwipeAction[] };
  selecting: boolean;
  selected: boolean;
  onSelectedChange: (selected: boolean) => void;
  onOpen: () => void;
}) {
  const t = useT();
  return (
    <SwipeActions start={swipe.start} end={swipe.end} disabled={selecting}>
      <article
        className="connection-card"
        data-selecting={selecting || undefined}
        data-selected={(selecting && selected) || undefined}
        // While selecting, the whole card toggles; the checkbox stays the
        // control for keyboard and screen readers.
        onClick={
          selecting
            ? (event) => {
                if (!(event.target as HTMLElement).closest("[role=checkbox]"))
                  onSelectedChange(!selected);
              }
            : undefined
        }
      >
        <div className="connection-card-header">
          {selecting && (
            <Checkbox
              className="connection-card-check"
              aria-label={`${t("selectConnection")} ${row.name}`}
              checked={selected}
              onCheckedChange={(value) => onSelectedChange(value === true)}
            />
          )}
          <StatusChip tone={tone} />
          <div className="connection-card-identity">
            {selecting ? (
              <span className="connection-name bidi-name">{row.name}</span>
            ) : (
              <button
                type="button"
                className="connection-name bidi-name"
                onClick={onOpen}
              >
                {row.name}
              </button>
            )}
            <span className="connection-card-facts">
              <EngineGlyph engine={row.engine} className="size-3.5" />
              <bdi>{engineName(row.engine)}</bdi>
              <Status value={status} tone={tone} plain />
            </span>
          </div>
          {!selecting && power}
        </div>
        {/* While selecting, a tap on the route selects the card too. */}
        <div inert={selecting}>
          <RouteLine connection={row} tone={tone} health={health} speed />
        </div>
        {badges}
        {!selecting && actions}
      </article>
    </SwipeActions>
  );
}
