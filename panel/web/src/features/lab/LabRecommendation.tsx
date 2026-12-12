import { Hammer, PencilRuler, Sparkles } from "lucide-react";
import { useT } from "@/lib/i18n";
import { Button } from "@/components/ui/button";
import { LabMethodIcon, LabMethodName } from "./LabMethod";
import { LabScore } from "./LabScore";
import { ms, mbps, percent } from "./lab-text";
import {
  labDirect,
  labGrade,
  labPicks,
  type Lab,
  type LabGoal,
  type LabResult,
} from "./lab-model";

const mean = (values: (number | undefined)[]) => {
  const known = values.filter((v): v is number => v !== undefined);
  return known.length
    ? known.reduce((a, b) => a + b, 0) / known.length
    : undefined;
};

/** The method to build for the chosen goal, why, and the two ways to build it. */
export function LabRecommendation({
  lab,
  nodes,
  goal,
  onBuild,
  onManual,
}: {
  lab: Lab;
  /** The exits the recommendation covers: one of them or the whole lab. */
  nodes: string[];
  goal: LabGoal;
  onBuild: (result: LabResult, nodes: string[]) => void;
  onManual: (result: LabResult) => void;
}) {
  const t = useT();
  const [best, second] = labPicks(lab, nodes, goal);
  const running = lab.state === "running";
  if (!best)
    return running ? null : (
      <section className="lab-best" data-empty>
        <p className="lab-best-why">
          {t(nodes.length > 1 ? "labBestNoneAll" : "labBestNone")}
        </p>
      </section>
    );
  const metrics = best.results.map((r) => r.metrics);
  const direct =
    nodes.length === 1 ? labDirect(lab, nodes[0], best.results[0]) : undefined;
  const facts: [string, string | undefined][] = [
    ["labUpload", mbps(mean(metrics.map((m) => m.upload_mbps)))],
    ["labDownload", mbps(mean(metrics.map((m) => m.download_mbps)))],
    ["labRTT", ms(mean(metrics.map((m) => m.rtt_ms)))],
    ["labStability", percent(mean(metrics.map((m) => m.stability)))],
  ];
  return (
    <section
      className="lab-best"
      data-tone={labGrade(best.score)}
      aria-labelledby="lab-best-title"
    >
      {/* Remounted per method, so a new leader arrives instead of swapping text. */}
      <div key={best.candidate} className="lab-best-head">
        <LabScore value={best.score} size="lg" />
        <div className="min-w-0 flex-1">
          <p className="lab-best-kicker">
            <Sparkles aria-hidden />
            {t(running ? "labBestSoFar" : "labBest")} · {t(`labGoal_${goal}`)}
          </p>
          <h3 id="lab-best-title" className="lab-best-title">
            <span aria-hidden>
              <LabMethodIcon candidate={best.candidate} />
            </span>
            <LabMethodName candidate={best.candidate} />
            <span className="lab-grade">
              {t(`labGrade_${labGrade(best.score)}`)}
            </span>
          </h3>
          {(nodes.length > 1 || direct) && (
            <p className="lab-best-why">
              {nodes.length > 1
                ? t("labBestAll").replace("{n}", String(nodes.length))
                : t(`labDirect_${direct}`)}
            </p>
          )}
          {second && (
            <p className="lab-best-second">
              {t("labSecond")}: <LabMethodName candidate={second.candidate} /> ·{" "}
              <bdi dir="ltr">{second.score}</bdi>
            </p>
          )}
        </div>
      </div>
      <dl className="lab-facts">
        {facts.map(([label, value]) => (
          <div key={label}>
            <dt>{t(label)}</dt>
            <dd dir="ltr">{value ?? "—"}</dd>
          </div>
        ))}
      </dl>
      {!running && (
        <div className="lab-best-actions">
          <Button onClick={() => onBuild(best.results[0], nodes)}>
            <Hammer data-icon="inline-start" />
            {nodes.length > 1
              ? t("labBuild").replace("{n}", String(nodes.length))
              : t("labBuildOne")}
          </Button>
          <Button variant="outline" onClick={() => onManual(best.results[0])}>
            <PencilRuler data-icon="inline-start" />
            {t("labManual")}
          </Button>
        </div>
      )}
    </section>
  );
}
