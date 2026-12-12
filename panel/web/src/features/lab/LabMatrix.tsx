import {
  ArrowDown,
  ArrowUp,
  CircleX,
  Clock,
  LoaderCircle,
  TriangleAlert,
  Trophy,
} from "lucide-react";
import { useT } from "@/lib/i18n";
import { LabMethodIcon, LabMethodName } from "./LabMethod";
import { LabScore } from "./LabScore";
import { labGradeKey, labTone, mbps, type LabTone } from "./lab-text";
import {
  labAverages,
  rankLab,
  type Lab,
  type LabGoal,
  type LabRanked,
} from "./lab-model";

/**
 * Every method on every exit. A cell opens that method on that exit. Explicit
 * roles keep it a table for screen readers on phones, where CSS turns each
 * row into a card.
 */
export function LabMatrix({
  lab,
  goal,
  names,
  onPick,
}: {
  lab: Lab;
  goal: LabGoal;
  names: Map<string, string>;
  onPick: (node: string, candidate: string) => void;
}) {
  const t = useT();
  const name = (node: string) => names.get(node) ?? node.slice(0, 8);
  const cells = new Map<string, LabRanked & { top: boolean }>();
  for (const node of lab.nodes) {
    const ranked = rankLab(lab.results, node, goal);
    // The best tunnel of this exit; the direct path is only the baseline.
    const top = ranked.find(
      (r) => r.score !== undefined && r.result.candidate !== "direct",
    );
    for (const r of ranked)
      cells.set(`${node} ${r.result.candidate}`, { ...r, top: r === top });
  }
  return (
    <div
      className="lab-matrix"
      tabIndex={0}
      role="region"
      aria-label={t("labMatrix")}
    >
      <table
        role="table"
        style={{ "--lab-exits": lab.nodes.length } as React.CSSProperties}
      >
        <thead role="rowgroup">
          <tr role="row">
            <th role="columnheader" scope="col">
              {t("labMethod")}
            </th>
            {lab.nodes.map((node) => (
              <th key={node} role="columnheader" scope="col">
                <bdi>{name(node)}</bdi>
              </th>
            ))}
          </tr>
        </thead>
        <tbody role="rowgroup">
          {labAverages(lab, lab.nodes, goal).map(({ candidate }) => (
            <tr key={candidate} role="row">
              <th role="rowheader" scope="row">
                <span className="lab-matrix-method">
                  <span className="lab-row-icon" aria-hidden>
                    <LabMethodIcon candidate={candidate} />
                  </span>
                  <LabMethodName candidate={candidate} />
                </span>
              </th>
              {lab.nodes.map((node) => (
                <td key={node} role="cell">
                  <div className="lab-cell-box">
                    <Cell
                      {...cells.get(`${node} ${candidate}`)!}
                      exit={name(node)}
                      onClick={() => onPick(node, candidate)}
                    />
                  </div>
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const STATUS_ICONS: Partial<Record<LabTone, React.ReactNode>> = {
  stalled: <TriangleAlert />,
  dead: <CircleX />,
  busy: <LoaderCircle className="animate-spin" />,
  idle: <Clock />,
};

function Cell({
  result,
  score,
  top,
  exit,
  onClick,
}: LabRanked & { top: boolean; exit: string; onClick: () => void }) {
  const t = useT();
  const tone = labTone(result, score);
  const { upload_mbps: up, download_mbps: down } = result.metrics;
  return (
    <button
      type="button"
      className="lab-cell"
      data-tone={tone}
      data-top={top || undefined}
      onClick={onClick}
    >
      {score === undefined ? (
        <span className="lab-cell-icon" aria-hidden>
          {STATUS_ICONS[tone]}
        </span>
      ) : (
        <LabScore value={score} />
      )}
      <span className="lab-cell-text">
        <bdi className="lab-cell-exit">{exit}</bdi>
        <span className="lab-cell-status">
          {t(labGradeKey(result, score))}
          {top && (
            <span className="lab-cell-top" title={t("labTop")}>
              <Trophy aria-hidden />
              <span className="sr-only">{t("labTop")}</span>
            </span>
          )}
        </span>
      </span>
      {up !== undefined && tone !== "idle" && (
        <span className="lab-cell-speeds">
          <span>
            <ArrowUp aria-hidden />
            {t("labUpload")}
            <bdi dir="ltr">{mbps(up)}</bdi>
          </span>
          <span>
            <ArrowDown aria-hidden />
            {t("labDownload")}
            <bdi dir="ltr">{mbps(down) ?? "—"}</bdi>
          </span>
        </span>
      )}
    </button>
  );
}
