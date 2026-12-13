import type { CSSProperties } from "react";
import { Pencil } from "lucide-react";
import { ActionButton } from "@/components/help";
import { Blank, EngineGlyph, Status } from "@/components/shared";
import { connectionStatus } from "@/lib/connection-filters";
import { engineName } from "@/lib/format";
import { useT } from "@/lib/i18n";
import type { Connection } from "@/lib/api";
import type { Tone } from "@/lib/connection-tone";
import type { HealthView } from "@/features/operations/types";
import { RouteLine } from "./RouteLine";
import { routeColumns } from "./route-line";
import { StatusChip } from "./StatusChip";

// The dashboard's connection list is a quick scan, not a second CRUD
// workspace: state, name and the route, which carries the live speed exactly
// as on the connection cards.
export function ConnectionSummary({
  connections,
  toneOf,
  health,
  limit = 6,
  onAdd,
  onEdit,
}: {
  connections: Connection[];
  /** The same verdict as on the Connections page (use-connection-tone). */
  toneOf: (connection: Connection) => Tone;
  health?: HealthView;
  limit?: number;
  onAdd: () => void;
  onEdit: (connection: Connection) => void;
}) {
  const t = useT();
  if (!connections.length) return <Blank onAdd={onAdd} />;
  const rows = connections.slice(0, limit);
  return (
    <ul
      className="dash-conn-list"
      aria-label={t("recent")}
      style={routeColumns(rows, t) as CSSProperties}
    >
      {rows.map((row) => {
        const tone = toneOf(row);
        return (
          <li key={row.id} className="dash-conn-row">
            <div className="dash-conn-grid">
              <div className="dash-conn-id">
                <StatusChip tone={tone} />
                <div className="min-w-0">
                  <p className="bidi-name font-medium [overflow-wrap:anywhere]">
                    {row.name}
                  </p>
                  <p className="flex items-center gap-1 text-xs text-muted-foreground">
                    <EngineGlyph engine={row.engine} className="size-3.5" />
                    <bdi>{engineName(row.engine)}</bdi>
                  </p>
                </div>
              </div>
              <div className="dash-conn-route">
                <RouteLine connection={row} tone={tone} health={health} speed />
              </div>
              <div className="dash-conn-actions">
                <Status value={connectionStatus(row)} tone={tone} />
                <ActionButton
                  variant="ghost"
                  size="icon"
                  label={`${t("edit")} ${row.name}`}
                  onClick={() => onEdit(row)}
                >
                  <Pencil />
                </ActionButton>
              </div>
            </div>
          </li>
        );
      })}
    </ul>
  );
}
