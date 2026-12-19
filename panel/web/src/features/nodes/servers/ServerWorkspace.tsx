// Servers → Servers: this panel's server and every joined one, with their
// load, what they carry and what they need.
import { useContext, useState } from "react";
import { ArrowUpDown } from "lucide-react";
import { ReorderList } from "@/components/ReorderList";
import { Blank } from "@/components/shared";
import { Card, CardContent } from "@/components/ui/card";
import {
  ConnectionToolbar,
  type ToolbarChoice,
} from "@/features/connections/ConnectionToolbar";
import { StatusChip } from "@/features/connections/StatusChip";
import { number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { usePanelRoute } from "@/lib/use-panel-route";
import { useReorder } from "@/lib/use-reorder";
import { panelVersion } from "@/lib/version";
import { serverLinks } from "../links/link-model";
import { pairAddress } from "../pair-address";
import type { Node } from "../types";
import type { ServerCommand } from "./ServerActions";
import { ServerDetails } from "./ServerDetails";
import { RenameServer, RevokeServer, ServerAgent } from "./ServerDialogs";
import {
  linksOf,
  listServers,
  serverLoad,
  serverNotes,
  serverSorts,
  serverStates,
  serverTone,
  type ServerRow,
} from "./server-model";
import { ServerComparison } from "./ServerComparison";
import { ServerTable } from "./ServerTable";

const sortLabels = {
  custom: "sortCustom",
  name: "sortName",
  status: "sortStatus",
} as const;

export function ServerWorkspace({
  nodes,
  onAdd,
  onConnect,
  onChanged,
}: {
  /** In the saved order. */
  nodes: Node[];
  onAdd: () => void;
  onConnect: (node: Node) => void;
  onChanged: () => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { params, updateParams } = usePanelRoute();
  const reorder = useReorder("nodes");
  const [asking, setAsking] = useState<{
    about: "rename" | "agent" | "revoke";
    id: string;
  }>();
  const links = serverLinks(nodes);
  const release = nodes.find((n) => n.local)?.version ?? panelVersion;
  const rows: ServerRow[] = nodes.map((node) => ({
    node,
    tone: serverTone(node),
    notes: serverNotes(node, release),
    load: serverLoad(node),
    address: pairAddress(node.inventory?.host),
    links: linksOf(node, links),
  }));
  const query = params.get("q") || "";
  const state = params.get("status") || "all";
  const sort = params.get("sort") || "custom";
  const shown = listServers(rows, { query, state, sort, locale });
  const details = rows.find((row) => row.node.id === params.get("node"));
  const at = details ? shown.indexOf(details) : -1;
  const stepTo = (index: number) =>
    at >= 0 && shown[index]
      ? () => updateParams({ node: shown[index].node.id })
      : undefined;
  const closeDetails = () => updateParams({ node: "", detail: "" });
  const asked = nodes.find((n) => n.id === asking?.id);
  function act(command: ServerCommand, node: Node) {
    if (command !== "details") closeDetails();
    switch (command) {
      case "details":
        return updateParams({ node: node.id, detail: "" }, true);
      case "connect":
        return onConnect(node);
      case "links":
        return updateParams({
          tab: "links",
          server: node.id,
          node: "",
          detail: "",
          q: "",
          status: "",
          sort: "",
        });
      default:
        return setAsking({ about: command, id: node.id });
    }
  }
  const choice = (
    id: string,
    label: string,
    value: string,
    options: ToolbarChoice["options"],
  ): ToolbarChoice => ({
    id,
    label: t(label),
    value,
    fallback: options[0].value,
    options,
    onChange: (next) =>
      updateParams({ [id]: next === options[0].value ? "" : next }),
  });
  const question = {
    node: asked!,
    onClose: () => setAsking(undefined),
    onDone: () => {
      setAsking(undefined);
      onChanged();
    },
  };
  return (
    <Card className="list-shell">
      <CardContent>
        <div className="@container flex min-w-0 flex-col gap-4">
          {reorder.active ? (
            <ReorderList
              label={t("reorderNodes")}
              items={shown.map(({ node, tone, address }) => ({
                id: node.id,
                label: node.name,
                leading: <StatusChip tone={tone} />,
                meta: (
                  <bdi dir="ltr" className="font-mono">
                    {address}
                  </bdi>
                ),
              }))}
              onSave={(next) =>
                reorder.save(
                  nodes.map((node) => node.id),
                  shown.map((row) => row.node.id),
                  next,
                )
              }
              onCancel={reorder.stop}
            />
          ) : (
            <>
              <ConnectionToolbar
                title={t("nodes")}
                placeholder={t("serverSearch")}
                query={query}
                onQuery={(q) => updateParams({ q })}
                filters={[
                  choice(
                    "status",
                    "status",
                    state,
                    serverStates
                      // Revoked ones are offered only while there are any.
                      .filter(
                        (value) =>
                          value !== "revoked" ||
                          nodes.some((n) => n.status === "revoked"),
                      )
                      .map((value) => ({
                        value,
                        label: t(
                          value === "all"
                            ? "allStatuses"
                            : `serverState_${value}`,
                        ),
                      })),
                  ),
                  choice(
                    "sort",
                    "sortBy",
                    sort,
                    serverSorts.map((value) => ({
                      value,
                      label: t(sortLabels[value]),
                    })),
                  ),
                ]}
                count={t("serverCount").replace(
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
              <ServerComparison
                rows={shown}
                open={(node) => act("details", node)}
              />
              {shown.length === 0 ? (
                <Blank
                  filtered
                  onAdd={onAdd}
                  onReset={() => updateParams({ q: "", status: "" })}
                />
              ) : (
                <ServerTable rows={shown} act={act} />
              )}
            </>
          )}
        </div>
      </CardContent>
      {details && (
        <ServerDetails
          row={details}
          act={act}
          onStep={{ previous: stepTo(at - 1), next: stepTo(at + 1) }}
          onClose={closeDetails}
        />
      )}
      {asked && asking?.about === "rename" && <RenameServer {...question} />}
      {asked && asking?.about === "revoke" && <RevokeServer {...question} />}
      {asked && asking?.about === "agent" && (
        <ServerAgent node={asked} onClose={question.onClose} />
      )}
    </Card>
  );
}
