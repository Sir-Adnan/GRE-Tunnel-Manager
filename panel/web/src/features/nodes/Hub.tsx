import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { toast } from "sonner";
import {
  FlaskConical,
  Gauge,
  Network,
  Plus,
  Route,
  Server,
  TriangleAlert,
} from "lucide-react";
import { api } from "@/lib/api";
import { usePoll } from "@/lib/use-poll";
import { usePanelRoute } from "@/lib/use-panel-route";
import { errorMessage, useT } from "@/lib/i18n";
import { engineName } from "@/lib/format";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Checkbox } from "@/components/ui/checkbox";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Steps } from "@/components/Steps";
import { pairAddress } from "./pair-address";
import { hubExits, linked, tunnelId, type HubExit } from "./hub-model";
import { HubInviteDialog } from "./HubInviteDialog";
import { HubConnectDialog } from "./HubConnectDialog";
import { HubMtuDialog } from "./HubMtuDialog";
import { HubForwardDialog } from "./HubForwardDialog";
import type { Node } from "./types";

type Job = {
  id: string;
  kind: string;
  state: string;
  created: string;
  steps: { node: string; result?: { state: string; code?: string } }[];
};
const finished = (j: Job) =>
  ["succeeded", "rolled_back", "needs_attention"].includes(j.state);
/** A failed job stays on its exit card for this long. */
const failureShown = 30 * 60 * 1000;

/** This server and its exits: shared invitation, batch connect, MTU and forwards. */
export function Hub({
  nodes,
  enabled,
  onSetup,
}: {
  nodes: Node[];
  enabled: boolean;
  onSetup: () => void;
}) {
  const t = useT();
  const { updateParams } = usePanelRoute();
  const exits = useMemo(() => hubExits(nodes), [nodes]);
  const local = nodes.find((n) => n.local);
  // The time of the last fetch dates failed jobs without reading the clock in render.
  const [{ jobs, at }, setJobs] = useState<{ jobs: Job[]; at: number }>({
    jobs: [],
    at: 0,
  });
  const [error, setError] = useState("");
  const [picked, setPicked] = useState<Set<string>>();
  const [dialog, setDialog] = useState<"invite" | "connect" | "forward">();
  const [mtuFor, setMtuFor] = useState<HubExit>();
  const active = jobs.some((j) => !finished(j));
  const wasActive = useRef(false);

  const refresh = useCallback(async () => {
    if (!enabled) return;
    const list = await api<Job[]>("nodes/pairs");
    setJobs({ jobs: list, at: Date.now() });
  }, [enabled]);
  useEffect(() => {
    if (!enabled) return;
    let alive = true;
    api<Job[]>("nodes/pairs")
      .then((list) => alive && setJobs({ jobs: list, at: Date.now() }))
      .catch((e) => alive && setError(errorMessage(e)));
    return () => {
      alive = false;
    };
  }, [enabled]);
  usePoll(() => refresh().catch((e) => setError(errorMessage(e))), {
    seconds: 2,
    enabled: active,
  });
  // When the last job ends, reload the Nodes so the tunnels show.
  useEffect(() => {
    if (wasActive.current && !active)
      window.dispatchEvent(new Event("gtm:nodes-refresh"));
    wasActive.current = active;
  }, [active]);

  const busyNodes = new Set(
    jobs.filter((j) => !finished(j)).flatMap((j) => j.steps.map((s) => s.node)),
  );
  const connectable = exits.filter(
    (e) =>
      e.state === "none" &&
      !e.reverse.length &&
      e.operable &&
      !busyNodes.has(e.node.id),
  );
  // Unconnected exits start selected; the user's choice wins once made.
  const selected = picked ?? new Set(connectable.map((e) => e.node.id));
  const toConnect = connectable.filter((e) => selected.has(e.node.id));
  const connected = exits.filter((e) => e.state === "connected");
  const joined = exits.filter(linked);
  const jobFor = (exit: HubExit) => {
    const mine = jobs.filter((j) => j.steps[1]?.node === exit.node.id);
    const last = mine[mine.length - 1];
    if (!last) return undefined;
    if (!finished(last)) return last;
    const failed =
      last.state !== "succeeded" &&
      at - new Date(last.created).getTime() < failureShown;
    return failed ? last : undefined;
  };
  const toggle = (id: string, on: boolean) => {
    const next = new Set(selected);
    if (on) next.add(id);
    else next.delete(id);
    setPicked(next);
  };
  const started = (message: string) => {
    setDialog(undefined);
    setMtuFor(undefined);
    setPicked(undefined);
    toast.success(message);
    void refresh().catch((e) => setError(errorMessage(e)));
  };

  return (
    <div className="hub">
      {error && (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      <section className="hub-center" aria-label={t("hubThisServer")}>
        <div className="hub-center-identity">
          <span className="hub-center-icon" aria-hidden>
            <Server />
          </span>
          <div className="min-w-0">
            <p className="text-xs text-muted-foreground">
              {t("hubThisServer")}
            </p>
            <p className="truncate font-semibold">
              <bdi>{local?.name || "—"}</bdi>
            </p>
            <bdi dir="ltr" className="font-mono text-xs text-muted-foreground">
              {pairAddress(local?.inventory?.host) || "—"}
            </bdi>
          </div>
          <Badge variant="outline" className="ms-auto tabular-nums">
            {t("hubConnectedCount")
              .replace("{n}", String(joined.length))
              .replace("{m}", String(exits.length))}
          </Badge>
        </div>
        <div className="hub-center-actions fill-actions">
          <Button
            variant="outline"
            disabled={!enabled}
            onClick={() => setDialog("invite")}
          >
            <Plus data-icon="inline-start" />
            {t("hubAddExits")}
          </Button>
          <Button
            variant="outline"
            disabled={!connected.length}
            onClick={() => setDialog("forward")}
          >
            <Route data-icon="inline-start" />
            {t("hubForward")}
          </Button>
          <Button
            variant="outline"
            disabled={!enabled || !exits.length}
            onClick={() => updateParams({ tab: "lab" })}
          >
            <FlaskConical data-icon="inline-start" />
            {t("labOpen")}
          </Button>
          <Button
            disabled={!enabled || !toConnect.length}
            onClick={() => setDialog("connect")}
          >
            <Network data-icon="inline-start" />
            {toConnect.length
              ? t("hubConnectAll").replace("{n}", String(toConnect.length))
              : t("hubConnect")}
          </Button>
        </div>
      </section>
      {!joined.length && (
        <section className="node-start" aria-labelledby="hub-start-title">
          <div className="node-start-head">
            <h2 id="hub-start-title">{t("hubStartTitle")}</h2>
            <p>{t("hubStartHelp")}</p>
          </div>
          <Steps
            label={t("hubStartTitle")}
            steps={[
              {
                id: "controller",
                title: t("hubStepController"),
                help: t(
                  enabled ? "nodeStepControllerDone" : "hubControllerOff",
                ),
                done: enabled,
                children: !enabled && (
                  <Button variant="outline" size="sm" onClick={onSetup}>
                    {t("setupGuide")}
                  </Button>
                ),
              },
              {
                id: "invite",
                title: t("hubStepInvite"),
                help: t("hubStepInviteHelp"),
                done: exits.length > 0,
                children: enabled && !exits.length && (
                  <Button size="sm" onClick={() => setDialog("invite")}>
                    <Plus data-icon="inline-start" />
                    {t("hubAddExits")}
                  </Button>
                ),
              },
              {
                id: "run",
                title: t("hubStepRun"),
                help: t("hubStepRunHelp"),
                done: exits.some((exit) => exit.node.status === "online"),
              },
              {
                id: "connect",
                title: t("hubStepConnect"),
                help: t("hubStepConnectHelp"),
                children: toConnect.length > 0 && (
                  <Button size="sm" onClick={() => setDialog("connect")}>
                    <Network data-icon="inline-start" />
                    {t("hubConnectAll").replace(
                      "{n}",
                      String(toConnect.length),
                    )}
                  </Button>
                ),
              },
              {
                id: "forward",
                title: t("hubStepForward"),
                help: t("hubStepForwardHelp"),
              },
            ]}
          />
        </section>
      )}
      {exits.length > 0 && <h2 className="hub-heading">{t("hubExits")}</h2>}
      {exits.length > 0 && (
        <ul className="hub-exits">
          {exits.map((exit) => {
            const job = jobFor(exit);
            const probe =
              exit.far &&
              exit.node.probes?.report.tunnels.find(
                (p) => p.id === exit.far!.id,
              );
            const selectable =
              exit.state === "none" &&
              !exit.reverse.length &&
              exit.operable &&
              !job;
            const reverseOnly =
              exit.state === "none" && exit.reverse.length > 0;
            return (
              <li
                key={exit.node.id}
                className="hub-exit"
                data-state={exit.state}
              >
                <div className="hub-exit-head">
                  {selectable && (
                    <Checkbox
                      checked={selected.has(exit.node.id)}
                      aria-label={t("hubSelect").replace(
                        "{name}",
                        exit.node.name,
                      )}
                      onCheckedChange={(on) =>
                        toggle(exit.node.id, on === true)
                      }
                    />
                  )}
                  <span
                    className="hub-dot"
                    data-status={exit.node.status}
                    aria-hidden
                  />
                  <bdi className="min-w-0 flex-1 truncate font-medium">
                    {exit.node.name}
                  </bdi>
                  <Badge variant={linked(exit) ? "default" : "outline"}>
                    {job
                      ? t(`pair_${job.state}`)
                      : reverseOnly
                        ? t("hubState_reverse")
                        : t(`hubState_${exit.state.replace("-", "_")}`)}
                  </Badge>
                </div>
                <bdi dir="ltr" className="hub-exit-path">
                  {exit.local
                    ? `GRE ${tunnelId(exit.local)} · ${exit.local.bind ?? ""} → ${exit.address}`
                    : exit.reverse.length
                      ? exit.reverse
                          .map(
                            (r) =>
                              `${engineName(r.engine)}${r.port ? ` :${r.port}` : ""}`,
                          )
                          .join(" · ")
                      : exit.address || "—"}
                </bdi>
                <dl className="hub-exit-facts">
                  {exit.local?.mtu !== undefined && (
                    <div>
                      <dt>{t("mtu")}</dt>
                      <dd className="tabular-nums">
                        {exit.local.mtu}
                        {exit.far?.mtu && exit.far.mtu !== exit.local.mtu
                          ? ` / ${exit.far.mtu}`
                          : ""}
                      </dd>
                    </div>
                  )}
                  {probe && (
                    <div>
                      <dt>{t("hubLatency")}</dt>
                      <dd className="tabular-nums">
                        {probe.ok && probe.rtt_ms !== undefined
                          ? `${probe.rtt_ms.toFixed(1)} ms`
                          : "—"}
                      </dd>
                    </div>
                  )}
                  {exit.node.version && (
                    <div>
                      <dt>{t("hubVersion")}</dt>
                      <dd className="tabular-nums">{exit.node.version}</dd>
                    </div>
                  )}
                </dl>
                {exit.mismatch && (
                  <p className="hub-note" data-tone="warning">
                    <TriangleAlert className="size-3.5" aria-hidden />
                    {t("hubMtuMismatch")
                      .replace("{a}", String(exit.local?.mtu))
                      .replace("{b}", String(exit.far?.mtu))}
                  </p>
                )}
                {exit.state === "one-side" && !job && (
                  <p className="hub-note">{t("hubOneSideHelp")}</p>
                )}
                {exit.state === "none" && !exit.operable && (
                  <p className="hub-note">
                    {exit.node.status === "online"
                      ? t("hubNotOperable")
                      : t("hubOffline")}
                  </p>
                )}
                {job?.steps.find((s) => s.result?.code) && (
                  <p className="hub-note" data-tone="warning">
                    {t(
                      `pairCode_${job.steps.find((s) => s.result?.code)!.result!.code}`,
                    )}
                  </p>
                )}
                {exit.state === "connected" && (
                  <div className="hub-exit-actions">
                    <Button
                      variant="ghost"
                      size="sm"
                      disabled={!!job}
                      onClick={() => setMtuFor(exit)}
                    >
                      <Gauge data-icon="inline-start" />
                      {t("hubSetMtu")}
                    </Button>
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {dialog === "invite" && (
        <HubInviteDialog onClose={() => setDialog(undefined)} />
      )}
      {dialog === "connect" && (
        <HubConnectDialog
          nodes={nodes}
          exits={toConnect}
          onStarted={(n) =>
            started(t("hubBatchStarted").replace("{n}", String(n)))
          }
          onClose={() => setDialog(undefined)}
        />
      )}
      {dialog === "forward" && (
        <HubForwardDialog
          exits={exits}
          onDone={() => started(t("hubForwardDone"))}
          onClose={() => setDialog(undefined)}
        />
      )}
      {mtuFor && (
        <HubMtuDialog
          exit={mtuFor}
          onStarted={() => started(t("hubMtuStarted"))}
          onClose={() => setMtuFor(undefined)}
        />
      )}
    </div>
  );
}
