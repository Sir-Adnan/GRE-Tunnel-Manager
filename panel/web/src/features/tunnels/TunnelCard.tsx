// One tunnel as a card (phones and narrow panes): its name with the switch,
// the route with its figures, then notes and the everyday actions. It shares
// the connection card's shape (styles/components.css).
import type { ReactNode } from "react";
import { EngineGlyph, Status } from "@/components/shared";
import { SwipeActions, type SwipeAction } from "@/components/SwipeActions";
import { StatusChip } from "@/features/connections/StatusChip";
import { engineName } from "@/lib/format";
import { useT } from "@/lib/i18n";
import { tunnelKind, type TunnelNote, type TunnelRow } from "./model";
import { TunnelNotes } from "./TunnelNotes";
import { TunnelRoute } from "./TunnelRoute";

export function TunnelCard({
  row,
  notes,
  power,
  actions,
  swipe,
  onOpen,
}: {
  row: TunnelRow;
  notes: TunnelNote[];
  /** The on/off switch. */
  power: ReactNode;
  /** Edit, details and the menu, across the foot. */
  actions: ReactNode;
  swipe: { start: SwipeAction[]; end: SwipeAction[] };
  onOpen: () => void;
}) {
  const t = useT();
  const { resource, tone } = row;
  const kind = tunnelKind(resource, t);
  return (
    <SwipeActions start={swipe.start} end={swipe.end}>
      <article className="connection-card">
        <div className="connection-card-header">
          <StatusChip tone={tone} />
          <div className="connection-card-identity">
            <button
              type="button"
              className="connection-name bidi-name"
              onClick={onOpen}
            >
              {resource.name}
            </button>
            <span className="connection-card-facts">
              <EngineGlyph engine={resource.engine} className="size-3.5" />
              <bdi>{engineName(resource.engine)}</bdi>
              {kind && (
                <>
                  · <bdi>{kind}</bdi>
                </>
              )}
              <Status value={resource.status} tone={tone} plain />
            </span>
          </div>
          {power}
        </div>
        <TunnelRoute row={row} speed />
        <TunnelNotes notes={notes} />
        {actions}
      </article>
    </SwipeActions>
  );
}
