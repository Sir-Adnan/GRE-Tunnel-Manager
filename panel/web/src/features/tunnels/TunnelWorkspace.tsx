// The list of one tunnel page (GRE or Reverse): tools, rows, reorder mode, the
// details dialog and every question a tunnel asks. The pages add their own
// header, forms and what the other server needs.
import { useContext, useState, type ReactNode } from "react";
import { ArrowUpDown } from "lucide-react";
import { ReorderList } from "@/components/ReorderList";
import { Blank, EngineGlyph } from "@/components/shared";
import { Card, CardContent } from "@/components/ui/card";
import { ConfigurationDialog } from "@/features/configuration/ConfigurationDialog";
import {
  ConnectionToolbar,
  type ToolbarChoice,
} from "@/features/connections/ConnectionToolbar";
import { StatusChip } from "@/features/connections/StatusChip";
import { healthState } from "@/features/connections/use-connection-tone";
import { DiagnoseDialog } from "@/features/diagnose/DiagnoseDialog";
import type { Listing } from "@/features/nodes/types";
import { useHealthView, useLoaded } from "@/features/operations/hooks";
import { LiveTrafficProvider } from "@/features/traffic/live";
import type { Inventory, Resource } from "@/lib/api";
import { engineName, number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { usePanelRoute } from "@/lib/use-panel-route";
import { useReorder } from "@/lib/use-reorder";
import {
  farAddress,
  isGRE,
  isOn,
  listTunnels,
  serverNames,
  tunnelEnds,
  tunnelNotes,
  tunnelSort,
  tunnelSorts,
  tunnelState,
  tunnelStates,
  tunnelTone,
  type TunnelRow,
} from "./model";
import type { TunnelCommand } from "./TunnelActions";
import { TunnelDetails } from "./TunnelDetails";
import { DeleteTunnel, ProtectTunnel, TurnOffTunnel } from "./TunnelDialogs";
import { TunnelTable } from "./TunnelTable";

const sortLabels = {
  custom: "sortCustom",
  name: "sortName",
  status: "sortStatus",
} as const;

/** The question on screen, about one tunnel. */
type Asking = {
  about: "off" | "delete" | "protect" | "diagnose" | "config";
  id: string;
};

export function TunnelWorkspace({
  inventory,
  kind,
  run,
  onAdd,
  onEdit,
  onDuplicate,
  renderPeer,
}: {
  inventory: Inventory;
  kind: "gre" | "reverse";
  run: (request: unknown) => Promise<void>;
  onAdd: () => void;
  onEdit: (resource: Resource) => void;
  onDuplicate?: (resource: Resource) => void;
  renderPeer: (resource: Resource) => ReactNode;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { params, updateParams } = usePanelRoute();
  const health = useHealthView().value;
  const { value: nodes } = useLoaded<Listing>("nodes", () => 60);
  const reorder = useReorder(kind);
  const [busy, setBusy] = useState(false);
  const [asking, setAsking] = useState<Asking>();

  const names = serverNames(nodes?.nodes);
  const addresses = inventory.host.addresses;
  const rows: TunnelRow[] = inventory.resources
    .filter((r) => isGRE(r) === (kind === "gre"))
    .map((resource) => {
      const owner =
        healthState(health, resource.id) === "off"
          ? undefined
          : health?.owners.find((o) => o.owner === resource.id);
      const peer = farAddress(resource, owner);
      return {
        resource,
        owner,
        tone: tunnelTone(resource, owner, addresses),
        ...tunnelEnds(resource, { peer, names, word: t }),
      };
    });
  const notesOf = (r: Resource) =>
    tunnelNotes(r, addresses, inventory.connections);

  const query = params.get("q") || "";
  const state = tunnelState(params.get("status"));
  const sort = tunnelSort(params.get("sort"));
  const engines = [...new Set(rows.map((row) => row.resource.engine))];
  const wanted = params.get("engine") ?? "all";
  const engine = engines.includes(wanted) ? wanted : "all";
  const shown = listTunnels(rows, { query, state, engine, sort, locale });
  const choice = (
    id: string,
    label: string,
    value: string,
    options: ToolbarChoice["options"],
  ): ToolbarChoice => ({
    id,
    label,
    value,
    fallback: options[0].value,
    options,
    onChange: (next) =>
      updateParams({ [id]: next === options[0].value ? "" : next }),
  });

  const open = rows.find((row) => row.resource.id === params.get("tunnel"));
  const at = open ? shown.indexOf(open) : -1;
  const stepTo = (index: number) =>
    at >= 0 && shown[index]
      ? () => updateParams({ tunnel: shown[index].resource.id })
      : undefined;
  const closeDetails = () => updateParams({ tunnel: "", detail: "" });
  const asked = rows.find((row) => row.resource.id === asking?.id)?.resource;
  const question = {
    resource: asked!,
    run,
    onClose: () => setAsking(undefined),
  };

  async function service(resource: Resource, verb: string) {
    setBusy(true);
    try {
      await run({
        action: verb === "logs" ? "logs" : "service",
        service: resource.id,
        verb,
      });
    } catch {
      /* The operation controller shows the server error. */
    } finally {
      setBusy(false);
    }
  }
  function act(command: TunnelCommand, r: Resource) {
    // A dialog about the tunnel takes the place of its details.
    const ask = (about: Asking["about"]) => {
      if (about !== "diagnose") closeDetails();
      setAsking({ about, id: r.id });
    };
    switch (command) {
      case "details":
        return updateParams({ tunnel: r.id, detail: "" }, true);
      case "peer":
        return updateParams({ tunnel: r.id, detail: "peer" }, true);
      case "edit":
        closeDetails();
        return onEdit(r);
      case "duplicate":
        closeDetails();
        return onDuplicate?.(r);
      case "toggle":
        return isOn(r) ? ask("off") : void service(r, "enable");
      case "restart":
      case "logs":
        return void service(r, command);
      default:
        return ask(command);
    }
  }

  return (
    <Card className="list-shell">
      <CardContent>
        <LiveTrafficProvider>
          <div className="@container flex min-w-0 flex-col gap-4">
            {rows.length === 0 ? (
              <Blank
                onAdd={onAdd}
                empty={{
                  title: "tunnelEmpty",
                  help: kind === "gre" ? "greEmptyHelp" : "reverseEmptyHelp",
                  add: kind === "gre" ? "add" : "quickConnectManual",
                }}
              />
            ) : reorder.active ? (
              <ReorderList
                label={t("reorderTunnels")}
                items={shown.map(({ resource: r, tone, to }) => ({
                  id: r.id,
                  label: r.name,
                  leading: <StatusChip tone={tone} />,
                  meta: (
                    <>
                      <EngineGlyph engine={r.engine} className="size-3.5" />
                      <bdi>{engineName(r.engine)}</bdi>
                      <bdi dir="ltr" className="font-mono">
                        {to.words ? r.port : to.main}
                      </bdi>
                    </>
                  ),
                }))}
                onSave={(next) =>
                  reorder.save(
                    rows.map((row) => row.resource.id),
                    shown.map((row) => row.resource.id),
                    next,
                  )
                }
                onCancel={reorder.stop}
              />
            ) : (
              <>
                <ConnectionToolbar
                  title={t(kind)}
                  placeholder={t("tunnelSearch")}
                  query={query}
                  onQuery={(q) => updateParams({ q })}
                  filters={[
                    choice(
                      "status",
                      t("status"),
                      state,
                      tunnelStates.map((value) => ({
                        value,
                        label: t(
                          value === "all"
                            ? "allStatuses"
                            : `tunnelState_${value}`,
                        ),
                      })),
                    ),
                    ...(engines.length > 1
                      ? [
                          choice("engine", t("engine"), engine, [
                            { value: "all", label: t("allEngines") },
                            ...engines.map((value) => ({
                              value,
                              label: engineName(value),
                            })),
                          ]),
                        ]
                      : []),
                    choice(
                      "sort",
                      t("sortBy"),
                      sort,
                      tunnelSorts.map((value) => ({
                        value,
                        label: t(sortLabels[value]),
                      })),
                    ),
                  ]}
                  count={t("tunnelCount").replace(
                    "{n}",
                    number(shown.length, locale),
                  )}
                  reorder={
                    shown.length > 1
                      ? [
                          {
                            id: "reorder",
                            label: t("reorder"),
                            icon: <ArrowUpDown />,
                            onSelect: () => {
                              // The saved order is what moves; a sort hides it.
                              if (sort !== "custom") updateParams({ sort: "" });
                              reorder.start();
                            },
                          },
                        ]
                      : undefined
                  }
                />
                {shown.length === 0 ? (
                  <Blank
                    filtered
                    onAdd={onAdd}
                    onReset={() =>
                      updateParams({ q: "", status: "", engine: "" })
                    }
                  />
                ) : (
                  <TunnelTable
                    rows={shown}
                    busy={busy}
                    act={act}
                    notesOf={notesOf}
                    healthOf={(id) => healthState(health, id)}
                  />
                )}
              </>
            )}
          </div>
          {open && (
            <TunnelDetails
              row={open}
              notes={notesOf(open.resource)}
              health={health}
              connections={inventory.connections}
              peer={renderPeer(open.resource)}
              act={act}
              run={run}
              onStep={{ previous: stepTo(at - 1), next: stepTo(at + 1) }}
              onClose={closeDetails}
            />
          )}
        </LiveTrafficProvider>
      </CardContent>
      {asked && asking?.about === "off" && (
        <TurnOffTunnel {...question} connections={inventory.connections} />
      )}
      {asked && asking?.about === "delete" && (
        <DeleteTunnel {...question} connections={inventory.connections} />
      )}
      {asked && asking?.about === "protect" && (
        <ProtectTunnel {...question} settings={health?.settings} />
      )}
      {asked && asking?.about === "config" && (
        <ConfigurationDialog
          resource={{
            id: asked.id,
            revision: asked.revision || "",
            name: asked.name,
          }}
          run={run}
          onClose={question.onClose}
        />
      )}
      <DiagnoseDialog
        key={asking?.about === "diagnose" ? asking.id : ""}
        owner={asking?.about === "diagnose" ? asked?.id : undefined}
        name={asked?.name}
        onClose={question.onClose}
      />
    </Card>
  );
}
