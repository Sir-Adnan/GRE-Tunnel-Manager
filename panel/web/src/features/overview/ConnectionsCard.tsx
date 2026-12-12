// The dashboard's connections: the first few with their route and live speed,
// shortcuts to each engine's list, and the way to all of them.
import { useContext } from "react";
import { EngineGlyph, SectionLink } from "@/components/shared";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ConnectionSummary } from "@/features/connections/ConnectionSummary";
import type { HealthView } from "@/features/operations/types";
import type { Connection } from "@/lib/api";
import { engineCounts } from "@/lib/connection-filters";
import type { Tone } from "@/lib/connection-tone";
import { engineName, number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";

const shownConnections = 6;

export function ConnectionsCard({
  connections,
  toneOf,
  health,
  add,
  edit,
  navigate,
}: {
  connections: Connection[];
  toneOf: (connection: Connection) => Tone;
  health?: HealthView;
  add: () => void;
  edit: (value: Connection) => void;
  navigate: (page: string, params?: Record<string, string>) => void;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const counts = engineCounts(connections);
  const total = connections.length;
  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <CardTitle>{t("recent")}</CardTitle>
          <div className="flex items-center gap-1">
            <span className="dash-engines">
              {(["haproxy", "realm", "kernel"] as const)
                .filter((id) => counts[id])
                .map((id) => (
                  <Button
                    key={id}
                    size="sm"
                    variant="ghost"
                    onClick={() => navigate("connections", { engine: id })}
                  >
                    <EngineGlyph engine={id === "kernel" ? "nftables" : id} />
                    {id === "kernel" ? t("forwarding") : engineName(id)}
                    <span className="text-muted-foreground tabular-nums">
                      {number(counts[id], locale)}
                    </span>
                  </Button>
                ))}
            </span>
            <SectionLink onClick={() => navigate("connections")}>
              {t("seeAll")}
            </SectionLink>
          </div>
        </div>
      </CardHeader>
      <CardContent>
        <ConnectionSummary
          connections={connections}
          toneOf={toneOf}
          health={health}
          limit={shownConnections}
          onAdd={add}
          onEdit={edit}
        />
        {total > shownConnections && (
          <Button
            variant="ghost"
            size="sm"
            className="mt-2"
            onClick={() => navigate("connections")}
          >
            {t("dashShowConnections").replace("{n}", number(total, locale))}
          </Button>
        )}
      </CardContent>
    </Card>
  );
}
