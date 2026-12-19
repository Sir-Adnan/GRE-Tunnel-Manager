import { useContext, useState, lazy, Suspense } from "react";
import { Code2, Plus, FileUp, Waypoints, Layers3 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { ActionButton, HelpTip } from "@/components/help";
import { PageTitle } from "@/components/shared";
import { Segmented } from "@/components/Segmented";
import { LocaleContext, useT } from "@/lib/i18n";
import { number } from "@/lib/format";
import { usePanelRoute } from "@/lib/use-panel-route";
import {
  creationEngine,
  creationEngines,
  engineCounts,
  engineFilter,
  engineFilters,
  matchesEngine,
} from "@/lib/connection-filters";
import type { Connection, Inventory } from "@/lib/api";
import { ConnectionTable } from "./ConnectionTable";
import { LiveTrafficProvider } from "@/features/traffic/live";
const DestinationGroups = lazy(() => import("./groups/DestinationGroups"));
const ConfigurationImport = lazy(() =>
  import("../configuration/ConfigurationImport").then((m) => ({
    default: m.ConfigurationImport,
  })),
);
const TwoServerWizard = lazy(() =>
  import("../wizard/TwoServerWizard").then((m) => ({
    default: m.TwoServerWizard,
  })),
);

const engineLabels: Record<string, string> = {
  all: "allEngines",
  kernel: "forwarding",
  haproxy: "HAProxy",
  realm: "Realm",
};

/** One Connections page for every listener engine; the engine filter lives in the URL. */
export function ConnectionWorkspace({
  inventory,
  add,
  edit,
  duplicate,
  run,
}: {
  inventory: Inventory;
  add: (engine: string, engines?: string[]) => void;
  edit: (connection: Connection) => void;
  duplicate: (connection: Connection) => void;
  run: (request: unknown) => Promise<void>;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const { params, updateParams, navigate } = usePanelRoute();
  // The two-server wizard lives in the URL (?wizard=gre), so the overview,
  // the command palette and this page can all open it.
  const wizard = params.get("wizard") === "gre";
  const grouped = inventory.capabilities.some((c) => c.destination_groups);
  const groupOpen = grouped && params.get("groups") === "1";
  const [importing, setImporting] = useState(false);
  const engine = engineFilter(params.get("engine"));
  const counts = engineCounts(inventory.connections);
  const connections = inventory.connections.filter((c) =>
    matchesEngine(c.engine, engine),
  );
  const create = () => add(creationEngine(engine), creationEngines(engine));
  return (
    <div className="page-stack">
      <PageTitle
        title={t("connections")}
        description={t("connectionsHelp")}
        action={
          <div className="flex flex-wrap items-center gap-2">
            <ActionButton
              variant="outline"
              size="icon"
              label={t("previewAllHelp")}
              onClick={() => void run({ action: "plan" }).catch(() => {})}
            >
              <Code2 />
            </ActionButton>
            <Button
              variant="outline"
              className="max-sm:w-11 max-sm:gap-0 max-sm:px-0!"
              aria-label={t("importConfiguration")}
              onClick={() => setImporting(true)}
            >
              <FileUp data-icon="inline-start" />
              <span className="max-sm:sr-only">{t("importShort")}</span>
            </Button>
            <Button
              variant="outline"
              className="max-sm:w-11 max-sm:gap-0 max-sm:px-0!"
              title={t("wizOpenHelp")}
              onClick={() => updateParams({ wizard: "gre" })}
            >
              <Waypoints data-icon="inline-start" />
              <span className="max-sm:sr-only">{t("wizOpen")}</span>
            </Button>
            <Button onClick={create}>
              <Plus data-icon="inline-start" />
              {t("newConnection")}
            </Button>
          </div>
        }
      />
      <div className="flex min-w-0 flex-wrap items-center justify-between gap-2">
        <Segmented
          label={t("engine")}
          value={engine}
          onChange={(value) =>
            updateParams({
              engine: value === "all" ? "" : value,
              connection: "",
            })
          }
          options={engineFilters.map((id) => ({
            value: id,
            label:
              id === "haproxy" || id === "realm"
                ? engineLabels[id]
                : t(engineLabels[id]),
            count: number(counts[id], locale),
          }))}
        />
        {grouped && (
          <div className="flex items-center gap-1 max-sm:w-full">
            <Button
              variant="outline"
              size="sm"
              className="max-sm:min-h-11 max-sm:flex-1"
              onClick={() => updateParams({ groups: "1" })}
            >
              <Layers3 data-icon="inline-start" />
              {t("dgTitle")}
            </Button>
            <HelpTip label={t("dgWhy")}>{t("dgExample")}</HelpTip>
          </div>
        )}
      </div>
      {groupOpen && (
        <Suspense fallback={null}>
          <DestinationGroups
            inventory={inventory}
            run={run}
            close={() => updateParams({ groups: "" })}
          />
        </Suspense>
      )}
      <Card className="list-shell">
        <CardContent>
          <LiveTrafficProvider>
            <ConnectionTable
              key={engine}
              connections={connections}
              onAdd={create}
              onEdit={edit}
              onDuplicate={duplicate}
              run={run}
              inventory={inventory}
            />
          </LiveTrafficProvider>
        </CardContent>
      </Card>
      {wizard && (
        <Suspense fallback={null}>
          <TwoServerWizard
            inventory={inventory}
            run={run}
            onClose={() => updateParams({ wizard: "" })}
            onDone={() => navigate("health")}
          />
        </Suspense>
      )}
      {importing && (
        <Suspense fallback={null}>
          <ConfigurationImport
            engine={
              engine === "realm"
                ? "realm"
                : engine === "kernel"
                  ? "nftables"
                  : "haproxy"
            }
            run={run}
            onClose={() => setImporting(false)}
          />
        </Suspense>
      )}
    </div>
  );
}
