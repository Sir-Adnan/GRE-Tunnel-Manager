// Servers → Tunnels: every tunnel between this panel's servers, wherever its
// ends are. New ones, edits, the switch and deletes reach both servers; the
// jobs that do it show above the list.
import { useContext } from "react";
import { Link2, Server } from "lucide-react";
import { toast } from "sonner";
import { Blank } from "@/components/shared";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import {
  ConnectionToolbar,
  type ToolbarChoice,
} from "@/features/connections/ConnectionToolbar";
import { healthState } from "@/features/connections/use-connection-tone";
import { useHealthView } from "@/features/operations/hooks";
import { LiveTrafficProvider } from "@/features/traffic/live";
import { parseStart } from "@/features/tunnel-wizard/scenarios";
import { api } from "@/lib/api";
import { engineName, number } from "@/lib/format";
import { errorMessage, LocaleContext, useT } from "@/lib/i18n";
import { requestID } from "@/lib/request-id";
import { usePanelRoute } from "@/lib/use-panel-route";
import { ConnectDialog } from "../connect/ConnectDialog";
import { HubForwardDialog } from "../HubForwardDialog";
import { hubExits, operable } from "../hub-model";
import { JobHistory } from "../jobs/JobHistory";
import { JobStrip } from "../jobs/JobStrip";
import { jobsInSight, jobTouches } from "../jobs/pair-jobs";
import { usePairJobs } from "../jobs/use-pair-jobs";
import type { Node } from "../types";
import { LinkDetails } from "./LinkDetails";
import { AskLink } from "./LinkDialogs";
import { LinkEditor } from "./LinkEditor";
import type { LinkCommand } from "./LinkActions";
import { linkAction, linkUpdate, mtuOnly, type LinkDraft } from "./link-edit";
import {
  freeServers,
  isGRELink,
  linkBlock,
  linkNotes,
  linkOn,
  linkSorts,
  linkStates,
  linkTone,
  listLinks,
  localEnd,
  serverLinks,
  sidesOf,
  type LinkRow,
  type ServerLink,
} from "./link-model";
import { LinkStart } from "./LinkStart";
import { LinkTable } from "./LinkTable";

/** What is open over the list; the page header opens some of them. */
export type LinkTask =
  | { kind: "new"; entrance?: string; exits?: string[] }
  | { kind: "edit"; id: string; mtu?: number }
  | { kind: "off" | "delete"; id: string }
  | { kind: "forward" | "history" };

export function LinkWorkspace({
  nodes,
  task: open,
  onTask: setOpen,
  onInvite,
  onChanged,
}: {
  nodes: Node[];
  task?: LinkTask;
  onTask: (task?: LinkTask) => void;
  onInvite: () => void;
  /** A job ended: this server's own tunnels may be different now. */
  onChanged: () => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { params, updateParams, navigate } = usePanelRoute();
  const health = useHealthView().value;
  const { jobs, at, error, refresh } = usePairJobs(true, onChanged);
  // The New tunnel guide opens the form prefilled: ?pair=kind[:preset:protocol].
  const requested = parseStart(params.get("pair"));

  const links = serverLinks(nodes);
  const rows: LinkRow[] = links.map((link) => {
    const here = localEnd(link)?.id;
    const owner =
      here && healthState(health, here) !== "off"
        ? health?.owners.find((o) => o.owner === here)
        : undefined;
    return { link, owner, notes: linkNotes(link), tone: linkTone(link, owner) };
  });
  const query = params.get("q") || "";
  const state = params.get("status") || "all";
  const sort = params.get("sort") || "server";
  const engines = [...new Set(links.map((l) => l.engine))];
  const engine = engines.includes(params.get("engine") ?? "")
    ? params.get("engine")!
    : "all";
  const servers = [
    ...new Map(
      links.flatMap((l) => sidesOf(l).map((s) => [s.node.id, s.node] as const)),
    ).values(),
  ];
  const server = servers.some((n) => n.id === params.get("server"))
    ? params.get("server")!
    : "all";
  const shown = listLinks(rows, {
    query,
    state,
    engine,
    server,
    sort,
    locale,
  });
  const busyOf = ({ link }: LinkRow) =>
    jobs.some((j) =>
      jobTouches(
        j,
        sidesOf(link).map((s) => ({ node: s.node.id, service: s.service })),
      ),
    );
  const nameOf = (id: string) => nodes.find((n) => n.id === id)?.name ?? id;
  const ready = nodes.filter(operable).length >= 2;
  const free = freeServers(nodes, links);
  const exits = hubExits(nodes);
  const find = (id?: string | null) => rows.find((row) => row.link.id === id);
  const detailed = find(params.get("link"));
  const at0 = detailed ? shown.indexOf(detailed) : -1;
  const stepTo = (index: number) =>
    at0 >= 0 && shown[index]
      ? () => updateParams({ link: shown[index].link.id })
      : undefined;
  const closeDetails = () => updateParams({ link: "", detail: "" });

  /** Queues one job on both servers; answers what went wrong, or "". */
  async function queue(path: string, body: unknown, done: string) {
    try {
      await api(path, body);
      toast.success(t(done));
      return "";
    } catch (e) {
      return errorMessage(e);
    } finally {
      void refresh();
    }
  }
  const change = (action: "on" | "off" | "delete", link: ServerLink) =>
    queue(
      "nodes/link",
      linkAction(requestID(), link, action),
      `linkStarted_${action}`,
    );
  async function save(link: ServerLink, draft: LinkDraft) {
    const id = requestID();
    // Older Agents know only an MTU change; it needs no restart either way.
    const mtu =
      linkBlock(link)?.code === "outdated"
        ? mtuOnly(id, link, draft)
        : undefined;
    const failed = await queue(
      mtu ? "nodes/mtu" : "nodes/link",
      mtu ?? linkUpdate(id, link, draft),
      "linkStarted_update",
    );
    if (!failed) setOpen(undefined);
    return failed;
  }
  function act(command: LinkCommand, link: ServerLink) {
    // A dialog about the tunnel takes the place of its details.
    if (command !== "details") closeDetails();
    switch (command) {
      case "details":
        return updateParams({ link: link.id, detail: "" }, true);
      case "edit":
        return setOpen({ kind: "edit", id: link.id });
      case "another":
        return setOpen({
          kind: "new",
          entrance: link.entrance.node.id,
          exits: [link.exit.node.id],
        });
      case "open":
        return navigate(isGRELink(link) ? "gre" : "reverse", {
          tunnel: localEnd(link)?.id ?? "",
        });
      case "delete":
        return setOpen({ kind: "delete", id: link.id });
      default:
        if (linkOn(link)) return setOpen({ kind: "off", id: link.id });
        return void change("on", link).then(
          (failed) => failed && toast.error(failed),
        );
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
  const asked = open && "id" in open ? find(open.id)?.link : undefined;
  const creating =
    open?.kind === "new"
      ? open
      : requested && { entrance: undefined, exits: undefined };
  const closeNew = () => {
    setOpen(undefined);
    if (requested) updateParams({ pair: "" });
  };

  return (
    <div className="flex min-w-0 flex-col gap-5">
      {error && (
        <Alert variant="destructive" role="alert">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      <JobStrip
        jobs={jobsInSight(jobs, at)}
        nameOf={nameOf}
        onChanged={refresh}
      />
      {links.length === 0 ? (
        <LinkStart
          nodes={nodes}
          onInvite={onInvite}
          onConnect={() => setOpen({ kind: "new" })}
        />
      ) : (
        <>
          {free.length > 0 && (
            <section className="link-free" aria-labelledby="link-free-title">
              <span className="link-free-icon" aria-hidden>
                <Server />
              </span>
              <div className="min-w-0 flex-1">
                <h2 id="link-free-title">
                  {t("linkFree").replace("{n}", number(free.length, locale))}
                </h2>
                <p>
                  {free.map((n, i) => (
                    <span key={n.id}>
                      {i > 0 && (locale === "fa" ? "، " : ", ")}
                      <bdi>{n.name}</bdi>
                    </span>
                  ))}
                </p>
              </div>
              <Button
                variant="outline"
                onClick={() =>
                  setOpen({ kind: "new", exits: free.map((n) => n.id) })
                }
              >
                <Link2 data-icon="inline-start" />
                {t("linkFreeConnect")}
              </Button>
            </section>
          )}
          <Card className="list-shell">
            <CardContent>
              <LiveTrafficProvider>
                <div className="@container flex min-w-0 flex-col gap-4">
                  <ConnectionToolbar
                    title={t("links")}
                    placeholder={t("linkSearch")}
                    query={query}
                    onQuery={(q) => updateParams({ q })}
                    filters={[
                      choice(
                        "status",
                        "status",
                        state,
                        linkStates.map((value) => ({
                          value,
                          label: t(
                            value === "all"
                              ? "allStatuses"
                              : `tunnelState_${value}`,
                          ),
                        })),
                      ),
                      ...(servers.length > 2
                        ? [
                            choice("server", "server", server, [
                              { value: "all", label: t("linkAllServers") },
                              ...servers.map((n) => ({
                                value: n.id,
                                label: n.name,
                              })),
                            ]),
                          ]
                        : []),
                      ...(engines.length > 1
                        ? [
                            choice("engine", "engine", engine, [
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
                        "sortBy",
                        sort,
                        linkSorts.map((value) => ({
                          value,
                          label: t(`linkSort_${value}`),
                        })),
                      ),
                    ]}
                    count={t("tunnelCount").replace(
                      "{n}",
                      number(shown.length, locale),
                    )}
                  />
                  {shown.length === 0 ? (
                    <Blank
                      filtered
                      onAdd={() => setOpen({ kind: "new" })}
                      onReset={() =>
                        updateParams({
                          q: "",
                          status: "",
                          engine: "",
                          server: "",
                        })
                      }
                    />
                  ) : (
                    <LinkTable
                      rows={shown}
                      busyOf={busyOf}
                      act={act}
                      healthOf={(id) => healthState(health, id)}
                    />
                  )}
                </div>
                {detailed && (
                  <LinkDetails
                    row={detailed}
                    busy={busyOf(detailed)}
                    health={health}
                    act={act}
                    onMtu={(mtu) => {
                      closeDetails();
                      setOpen({ kind: "edit", id: detailed.link.id, mtu });
                    }}
                    onStep={{
                      previous: stepTo(at0 - 1),
                      next: stepTo(at0 + 1),
                    }}
                    onClose={closeDetails}
                  />
                )}
              </LiveTrafficProvider>
            </CardContent>
          </Card>
        </>
      )}
      {creating && ready && (
        <ConnectDialog
          nodes={nodes}
          entrance={creating.entrance}
          exits={creating.exits}
          start={
            requested ? { ...requested, kind: requested.engine } : undefined
          }
          onStarted={(n) => {
            closeNew();
            toast.success(t("hubBatchStarted").replace("{n}", String(n)));
            void refresh();
          }}
          onClose={closeNew}
        />
      )}
      {open?.kind === "forward" && (
        <HubForwardDialog
          exits={exits}
          onDone={() => {
            setOpen(undefined);
            toast.success(t("hubForwardDone"));
            window.dispatchEvent(new Event("gtm:nodes-refresh"));
          }}
          onClose={() => setOpen(undefined)}
        />
      )}
      {open?.kind === "history" && (
        <JobHistory
          jobs={jobs}
          nameOf={nameOf}
          onClose={() => setOpen(undefined)}
        />
      )}
      {asked && open?.kind === "edit" && (
        <LinkEditor
          key={asked.id}
          link={asked}
          nodes={nodes}
          suggestedMtu={open.mtu}
          submit={save}
          onClose={() => setOpen(undefined)}
        />
      )}
      {asked && (open?.kind === "off" || open?.kind === "delete") && (
        <AskLink
          about={open.kind}
          link={asked}
          submit={change}
          onClose={() => setOpen(undefined)}
        />
      )}
    </div>
  );
}
