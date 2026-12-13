import { useMemo, useState } from "react";
import { LayoutDashboard } from "lucide-react";
import { ActionButton } from "@/components/help";
import { healthCadence, useHealthView } from "@/features/operations/hooks";
import { RefreshMenu } from "@/components/RefreshMenu";
import { LiveTrafficProvider } from "@/features/traffic/live";
import { attentionItems } from "@/lib/attention";
import { useConnectionTone } from "@/features/connections/use-connection-tone";
import { connectionBadges } from "@/features/check/badges";
import { isProblem } from "@/features/health/filter";
import { useLoaded } from "@/features/operations/hooks";
import type { Listing } from "@/features/nodes/types";
import {
  useAdoptBrowserLayout,
  useDashboardLayout,
} from "@/lib/use-dashboard-layout";
import { useT } from "@/lib/i18n";
import { applyOrder, inventoryIds } from "@/lib/order-list";
import { usePanelRoute } from "@/lib/use-panel-route";
import type { Connection, Inventory } from "@/lib/api";
import { ArrangeDashboard } from "./overview/ArrangeDashboard";
import { AttentionPanel } from "./overview/AttentionPanel";
import { ConnectionsCard } from "./overview/ConnectionsCard";
import { DashboardFigures } from "./overview/DashboardFigures";
import { DashboardGrid } from "./overview/DashboardGrid";
import { GettingStarted } from "./overview/GettingStarted";
import { HealthStrip } from "./overview/HealthStrip";
import { HostHeader } from "./overview/HostHeader";
import { issueTone } from "./overview/figures";
import { LiveTelemetry } from "./overview/LiveTelemetry";
import { NetworkMap } from "./overview/NetworkMap";

/** Bring the attention list into view and give it the focus. */
function showIssues() {
  const list = document.getElementById("attention");
  list?.scrollIntoView({ block: "center" });
  list?.focus({ preventScroll: true });
}

/**
 * The dashboard, a live command center: the host, then six sections the user
 * can move and hide (lib/dashboard-layout): four figures, the server's load,
 * what to fix, the network map, the connections with their live speed, and
 * tunnel health. One live-traffic poll and one health read serve them all.
 */
export function Overview({
  inventory,
  add,
  edit,
  navigate,
}: {
  inventory: Inventory;
  add: () => void;
  edit: (value: Connection) => void;
  navigate: (page: string, params?: Record<string, string>) => void;
}) {
  const t = useT();
  const { params, updateParams } = usePanelRoute();
  const layout = useDashboardLayout();
  useAdoptBrowserLayout();
  const [columns, setColumns] = useState(false);
  const { value: health, reload: reloadHealth } = useHealthView();
  const { firewall, toneOf } = useConnectionTone(health);
  // Health in the order of the lists, like everything else here.
  const owners = applyOrder(
    health?.owners ?? [],
    inventoryIds(inventory),
    (o) => o.owner,
  );
  // Names and presence of far servers on the map; nothing without Nodes.
  const { value: nodes } = useLoaded<Listing>("nodes", (v) =>
    v?.enabled ? 60 : 0,
  );
  const issues = attentionItems({
    ...inventory,
    failing: health?.settings.enabled ? owners.filter(isProblem) : [],
    load: health?.load?.map(({ resource, percent }) => ({
      id: resource,
      name: t(`load_${resource}`),
      percent,
    })),
    line: health?.line?.trouble
      ? { name: t("lineTitle"), key: `attention_line_${health.line.trouble}` }
      : undefined,
    blocked: inventory.connections.flatMap((c) =>
      connectionBadges(c, firewall)
        .filter((b) => b.tone === "problem")
        .map((b) => ({ id: c.id, name: c.name, key: b.key })),
    ),
  });
  const running =
    inventory.connections.filter((c) =>
      ["active", "configured"].includes(c.status || ""),
    ).length + inventory.resources.filter((r) => r.status === "active").length;
  // One state per service that should run, for the figure's segments.
  const tones = [
    ...inventory.connections.filter((c) => c.enabled).map(toneOf),
    ...inventory.resources
      .filter((r) => r.configured)
      .map((r) => (r.status === "active" ? "ok" : "problem")),
  ];
  // GRE bytes are the forwards' bytes again; keep them out of the total.
  const gre = useMemo(
    () =>
      new Set(
        inventory.resources.filter((r) => r.engine === "gre").map((r) => r.id),
      ),
    [inventory.resources],
  );
  // A section that is not shown asks the server for nothing.
  const showsSpeed = (["figures", "map", "connections"] as const).some(
    (section) => !layout.hidden.includes(section),
  );
  return (
    <LiveTrafficProvider enabled={showsSpeed} uncounted={gre}>
      <div className="page-stack">
        <HostHeader
          host={inventory.host}
          add={add}
          navigate={navigate}
          tools={
            <>
              <RefreshMenu
                align="start"
                rows={[
                  { scope: "live" },
                  {
                    scope: "health",
                    auto: healthCadence(health),
                    idle: !health?.settings.enabled,
                  },
                ]}
              />
              <ActionButton
                variant="outline"
                size="icon"
                label={t("dashArrange")}
                onClick={() => updateParams({ arrange: "1" })}
              >
                <LayoutDashboard />
              </ActionButton>
            </>
          }
        />
        <GettingStarted
          connections={
            inventory.connections.length + inventory.resources.length
          }
          add={add}
          navigate={navigate}
          onChanged={() => void reloadHealth()}
        />
        <DashboardGrid
          layout={layout}
          label={t("overviewBlockStatus")}
          onColumns={setColumns}
          content={{
            figures: (
              <DashboardFigures
                forwards={inventory.connections.filter((c) => c.enabled).length}
                tunnels={inventory.resources.filter((r) => r.configured).length}
                running={running}
                tones={tones}
                issues={issues.map((item) => ({
                  name: item.name,
                  tone: issueTone(item),
                }))}
                health={health}
                navigate={navigate}
                onIssues={showIssues}
              />
            ),
            server: <LiveTelemetry load={inventory.host.load} />,
            attention: issues.length > 0 && (
              <AttentionPanel items={issues} navigate={navigate} />
            ),
            map: (
              <NetworkMap
                inventory={inventory}
                health={health}
                nodes={nodes}
                toneOf={toneOf}
                navigate={navigate}
              />
            ),
            connections: (
              <ConnectionsCard
                connections={inventory.connections}
                toneOf={toneOf}
                health={health}
                add={add}
                edit={edit}
                navigate={navigate}
              />
            ),
            health: (
              <HealthStrip view={health} owners={owners} navigate={navigate} />
            ),
          }}
        />
        <ArrangeDashboard
          open={params.get("arrange") === "1"}
          onOpenChange={(open) => updateParams({ arrange: open ? "1" : "" })}
          columns={columns}
        />
      </div>
    </LiveTrafficProvider>
  );
}
