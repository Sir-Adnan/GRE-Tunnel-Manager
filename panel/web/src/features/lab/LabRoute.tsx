import { Check, LoaderCircle, Server, TriangleAlert } from "lucide-react";
import { useT } from "@/lib/i18n";
import { LabMethodName } from "./LabMethod";
import {
  labDirection,
  labGrade,
  labLane,
  type Lab,
  type LabGoal,
} from "./lab-model";

/**
 * The lab as a picture: the entrance on one side, one lane per exit on the
 * other. The lane being tried carries packets, from the side that opens the
 * link while it is set up and both ways while it is measured; a finished lane shows its best
 * method. Decorative drawing, with the same facts as text in every lane.
 */
export function LabRoute({
  lab,
  goal,
  entrance,
  names,
}: {
  lab: Lab;
  goal: LabGoal;
  entrance: string;
  names: Map<string, string>;
}) {
  const t = useT();
  const count = lab.nodes.length;
  const lanes = lab.nodes.map((node) => labLane(lab, node, goal));
  return (
    <div className="lab-route" role="group" aria-label={t("labRoute")}>
      <div className="lab-entrance">
        <span
          className="lab-node-icon"
          data-live={lab.state === "running" || undefined}
          aria-hidden
        >
          <Server />
        </span>
        <span className="lab-node-role">{t("connectEntrance")}</span>
        <span className="lab-node-name">
          <bdi>{entrance}</bdi>
        </span>
      </div>
      <div className="lab-wires" aria-hidden>
        <svg viewBox={`0 0 100 ${count * 100}`} preserveAspectRatio="none">
          {lanes.map(({ node, state, current }, i) => {
            const from = count * 50;
            const to = i * 100 + 50;
            const d = `M0 ${from} C55 ${from} 45 ${to} 100 ${to}`;
            return (
              <g key={node} data-state={state}>
                <path className="lab-wire" d={d} />
                {(state === "setup" ||
                  state === "measuring" ||
                  state === "cleanup") && (
                  <path
                    className="lab-packets"
                    data-back={
                      (state !== "measuring" &&
                        current &&
                        labDirection(current.candidate) === "in") ||
                      undefined
                    }
                    d={d}
                    pathLength={100}
                  />
                )}
                {state === "measuring" && (
                  <path
                    className="lab-packets"
                    data-back
                    d={d}
                    pathLength={100}
                  />
                )}
              </g>
            );
          })}
        </svg>
      </div>
      <ul className="lab-lanes">
        {lanes.map(({ node, current, tried, total, best, state }) => (
          <li
            key={node}
            className="lab-lane"
            data-state={state}
            data-tone={
              state === "ok" && best ? labGrade(best.score!) : undefined
            }
          >
            <span className="lab-lane-icon" aria-hidden>
              {current ? (
                <LoaderCircle className="animate-spin" />
              ) : state === "ok" ? (
                <Check />
              ) : state === "bad" ? (
                <TriangleAlert />
              ) : (
                <Server />
              )}
            </span>
            <span className="lab-lane-text">
              <span className="lab-node-name">
                <bdi>{names.get(node) ?? node.slice(0, 8)}</bdi>
              </span>
              <span className="lab-lane-now">
                {current ? (
                  <>
                    {t(`labState_${current.state}`)} ·{" "}
                    <LabMethodName candidate={current.candidate} /> ·{" "}
                    {t(`labDir_${labDirection(current.candidate)}`)}
                  </>
                ) : state === "ok" && best ? (
                  <>
                    {t("labBest")} ·{" "}
                    <LabMethodName candidate={best.result.candidate} />
                  </>
                ) : (
                  t(
                    state === "bad"
                      ? "labVerdict_unreachable"
                      : state === "skipped" && tried
                        ? "labLanePartial"
                        : `labState_${state}`,
                  )
                )}
              </span>
            </span>
            <span className="lab-lane-count" dir="ltr">
              {tried}/{total}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}
