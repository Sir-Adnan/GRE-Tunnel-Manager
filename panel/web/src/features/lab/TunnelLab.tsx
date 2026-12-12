import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { toast } from "sonner";
import { FlaskConical, Plus, Square } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import { usePoll } from "@/lib/use-poll";
import { usePanelRoute } from "@/lib/use-panel-route";
import { errorMessage, useT } from "@/lib/i18n";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Segmented } from "@/components/Segmented";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { hubExits } from "@/features/nodes/hub-model";
import { HubConnectDialog } from "@/features/nodes/HubConnectDialog";
import type { Node } from "@/features/nodes/types";
import { LabSetup } from "./LabSetup";
import { LabRoute } from "./LabRoute";
import { LabRecommendation } from "./LabRecommendation";
import { LabRanking } from "./LabRanking";
import { LabMatrix } from "./LabMatrix";
import { LabLegend } from "./LabLegend";
import {
  LAB_GOALS,
  labCovered,
  labPairParam,
  labReady,
  labSecondsLeft,
  labSettled,
  labStart,
  type Lab,
  type LabGoal,
  type LabResult,
} from "./lab-model";

/**
 * The Tunnel Lab page: choose exits and methods, watch the trials, then build
 * the best one through the hub or take it to the two-server form.
 */
export function TunnelLab({ nodes }: { nodes: Node[] }) {
  const t = useT();
  const { updateParams } = usePanelRoute();
  const exits = useMemo(() => hubExits(nodes), [nodes]);
  const names = useMemo(
    () => new Map(nodes.map((n) => [n.id, n.name])),
    [nodes],
  );
  // undefined: not asked yet; null: this panel has run no lab since it started.
  const [lab, setLab] = useState<Lab | null>();
  const [setup, setSetup] = useState(false);
  const [goal, setGoal] = useState<LabGoal>("balanced");
  const [scope, setScope] = useState("");
  const [open, setOpen] = useState<string>();
  const [stopping, setStopping] = useState(false);
  const [error, setError] = useState("");
  const [building, setBuilding] = useState<{
    result: LabResult;
    nodes: string[];
  }>();
  const running = lab?.state === "running";

  const load = useCallback(async (signal?: AbortSignal) => {
    try {
      setLab(await api<Lab>("nodes/lab", undefined, signal));
      setError("");
    } catch (e) {
      if (signal?.aborted) return;
      // No lab yet, or the panel restarted: labs live in its memory only.
      if (e instanceof ApiError && e.status === 404) setLab(null);
      else setError(errorMessage(e));
    }
  }, []);
  usePoll(load, { seconds: 1.5, enabled: lab === undefined || running });
  // Engines a trial installed show up in the servers' next reports.
  const wasRunning = useRef(false);
  useEffect(() => {
    if (wasRunning.current && !running)
      window.dispatchEvent(new Event("gtm:nodes-refresh"));
    wasRunning.current = running;
  }, [running]);

  if (lab === undefined)
    return error ? (
      <Alert variant="destructive" role="alert">
        <AlertDescription>{error}</AlertDescription>
      </Alert>
    ) : (
      <Skeleton className="h-60 w-full" />
    );

  const asking = setup || !lab;
  const node = lab?.nodes.length === 1 ? lab.nodes[0] : scope;
  const shown = lab && lab.nodes.includes(node) ? node : "";
  const covered = lab
    ? shown
      ? [shown]
      : running
        ? lab.nodes
        : labCovered(lab)
    : [];
  const settled = lab?.results.filter(labSettled).length ?? 0;
  const left = lab ? labSecondsLeft(lab) : 0;
  const build = (result: LabResult, on: string[]) =>
    setBuilding({ result, nodes: on });
  const manual = (result: LabResult) =>
    updateParams({
      tab: "pairs",
      pair: labPairParam(result, lab!.control_port),
    });

  return (
    <div className="lab">
      <header className="lab-intro">
        <span className="hub-center-icon" aria-hidden>
          <FlaskConical />
        </span>
        <div className="min-w-0 flex-1">
          <h2>{t("labTitle")}</h2>
          <p>{t("labIntro")}</p>
        </div>
        {lab && !running && !asking && (
          <Button variant="outline" onClick={() => setSetup(true)}>
            <Plus data-icon="inline-start" />
            {t("labNew")}
          </Button>
        )}
      </header>
      {error && (
        <Alert variant="destructive" role="alert">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {asking &&
        (exits.some(labReady) ? (
          <LabSetup
            nodes={nodes}
            exits={exits}
            onStarted={(started) => {
              setLab(started);
              setSetup(false);
              setScope("");
              setOpen(undefined);
              setStopping(false);
            }}
            onCancel={lab ? () => setSetup(false) : undefined}
          />
        ) : (
          <section className="node-start">
            <div className="node-start-head">
              <h2>{t("labEmptyTitle")}</h2>
              <p>{t("labEmptyHelp")}</p>
            </div>
            <div>
              <Button onClick={() => updateParams({ tab: "hub" })}>
                {t("labGoHub")}
              </Button>
            </div>
          </section>
        ))}
      {lab && !asking && (
        <>
          <section className="lab-stage" data-running={running || undefined}>
            <LabRoute
              lab={lab}
              goal={goal}
              entrance={nodes.find((n) => n.local)?.name || "—"}
              names={names}
            />
            {running ? (
              <div className="lab-progress">
                <div
                  className="lab-progress-track"
                  role="progressbar"
                  aria-label={t("labProgressLabel")}
                  aria-valuemin={0}
                  aria-valuemax={lab.results.length}
                  aria-valuenow={settled}
                >
                  <i
                    style={{
                      transform: `scaleX(${settled / lab.results.length})`,
                    }}
                  />
                </div>
                <span className="lab-progress-text">
                  {t("labProgress")
                    .replace("{n}", String(settled))
                    .replace("{m}", String(lab.results.length))}{" "}
                  ·{" "}
                  {left < 60
                    ? t("labLeftSoon")
                    : t("labLeft").replace(
                        "{n}",
                        String(Math.round(left / 60)),
                      )}
                </span>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={stopping}
                  onClick={() => {
                    setStopping(true);
                    api<Lab>("nodes/lab/cancel", { id: lab.id }).catch((e) => {
                      setStopping(false);
                      setError(errorMessage(e));
                    });
                  }}
                >
                  <Square data-icon="inline-start" />
                  {t(stopping ? "labStopping" : "labStop")}
                </Button>
              </div>
            ) : (
              lab.state === "cancelled" && (
                <p className="lab-note">{t("labStopped")}</p>
              )
            )}
          </section>
          <div className="lab-filters">
            <div className="lab-filter">
              <span id="lab-goal">{t("labGoal")}</span>
              <Segmented
                label={t("labGoal")}
                value={goal}
                options={LAB_GOALS.map((value) => ({
                  value,
                  label: t(`labGoal_${value}`),
                }))}
                onChange={(value) => setGoal(value as LabGoal)}
              />
            </div>
            {lab.nodes.length > 1 && (
              <div className="lab-filter">
                <span>{t("labScope")}</span>
                <Segmented
                  label={t("labScope")}
                  value={shown}
                  options={[
                    { value: "", label: t("labAllExits") },
                    ...lab.nodes.map((id) => ({
                      value: id,
                      label: <bdi>{names.get(id) ?? id.slice(0, 8)}</bdi>,
                    })),
                  ]}
                  onChange={(value) => {
                    setScope(value);
                    setOpen(undefined);
                  }}
                />
              </div>
            )}
          </div>
          <LabRecommendation
            lab={lab}
            nodes={covered}
            goal={goal}
            onBuild={build}
            onManual={manual}
          />
          <LabLegend />
          {shown ? (
            <LabRanking
              lab={lab}
              node={shown}
              goal={goal}
              open={open}
              onOpen={setOpen}
              onBuild={build}
              onManual={manual}
            />
          ) : (
            <LabMatrix
              lab={lab}
              goal={goal}
              names={names}
              onPick={(id, candidate) => {
                setScope(id);
                setOpen(candidate);
              }}
            />
          )}
          <p className="lab-note">{t("labShort")}</p>
        </>
      )}
      {building && (
        <HubConnectDialog
          nodes={nodes}
          exits={exits.filter((e) => building.nodes.includes(e.node.id))}
          start={labStart(building.result, lab!.control_port)}
          onStarted={(count) => {
            setBuilding(undefined);
            toast.success(t("hubBatchStarted").replace("{n}", String(count)));
            updateParams({ tab: "hub" });
          }}
          onClose={() => setBuilding(undefined)}
        />
      )}
    </div>
  );
}
