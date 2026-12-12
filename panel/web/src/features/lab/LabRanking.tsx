import { useRef } from "react";
import {
  ArrowDown,
  ArrowUp,
  ChevronDown,
  Hammer,
  PencilRuler,
} from "lucide-react";
import { useT } from "@/lib/i18n";
import { useFlip } from "@/lib/use-flip";
import { Button } from "@/components/ui/button";
import { Sparkline } from "@/components/Sparkline";
import { LabMethodIcon, LabMethodName } from "./LabMethod";
import { LabScore } from "./LabScore";
import {
  labGradeKey,
  labReason,
  labStatusKey,
  labTone,
  mbps,
  ms,
  percent,
} from "./lab-text";
import {
  labActive,
  rankLab,
  type Lab,
  type LabGoal,
  type LabResult,
} from "./lab-model";

/**
 * One exit's methods, best first for the goal. Rows glide to their new place
 * when a result arrives or the goal changes; each opens to every number.
 */
export function LabRanking({
  lab,
  node,
  goal,
  open,
  onOpen,
  onBuild,
  onManual,
}: {
  lab: Lab;
  node: string;
  goal: LabGoal;
  open?: string;
  onOpen: (candidate: string | undefined) => void;
  onBuild: (result: LabResult, nodes: string[]) => void;
  onManual: (result: LabResult) => void;
}) {
  const t = useT();
  const list = useRef<HTMLOListElement>(null);
  const ranked = rankLab(lab.results, node, goal);
  useFlip(list, ranked.map((r) => r.result.candidate).join());
  // Bars share one scale, so both directions and all methods compare at sight.
  const top = Math.max(
    1,
    ...ranked.flatMap(({ result: { metrics: m } }) => [
      m.upload_mbps ?? 0,
      m.download_mbps ?? 0,
    ]),
  );
  return (
    <ol className="lab-ranking" ref={list} aria-label={t("labRanking")}>
      {ranked.map(({ result, score }, i) => {
        const { candidate, metrics: m } = result;
        const tone = labTone(result, score);
        const expanded = open === candidate;
        const measured = m.upload_mbps !== undefined && tone !== "idle";
        const id = `lab-row-${candidate.replace(":", "-")}`;
        return (
          <li
            key={candidate}
            data-flip={candidate}
            className="lab-row"
            data-tone={tone}
            data-best={(i === 0 && score !== undefined) || undefined}
          >
            <button
              type="button"
              className="lab-row-head"
              aria-expanded={expanded}
              aria-controls={id}
              onClick={() => onOpen(expanded ? undefined : candidate)}
            >
              <span className="lab-rank" aria-hidden>
                {score !== undefined ? i + 1 : "–"}
              </span>
              <span className="lab-row-icon" aria-hidden>
                <LabMethodIcon candidate={candidate} />
              </span>
              <span className="lab-row-name">
                <LabMethodName candidate={candidate} />
                <span className="lab-status">
                  {t(labGradeKey(result, score))}
                </span>
              </span>
              {measured ? (
                <span className="lab-bars">
                  <Bar
                    icon={<ArrowUp />}
                    label={t("labUpload")}
                    value={m.upload_mbps}
                    top={top}
                  />
                  <Bar
                    icon={<ArrowDown />}
                    label={t("labDownload")}
                    value={m.download_mbps}
                    top={top}
                  />
                </span>
              ) : (
                <span
                  className="lab-bars"
                  data-empty
                  data-busy={labActive(result) || undefined}
                />
              )}
              <span className="lab-row-rtt">
                <span>{t("labRTT")}</span>
                <bdi dir="ltr">{ms(m.rtt_ms) ?? "—"}</bdi>
              </span>
              <span className="lab-row-score">
                {score === undefined ? "—" : <LabScore value={score} />}
              </span>
              <ChevronDown className="lab-row-chevron" aria-hidden />
            </button>
            {expanded && (
              <div id={id} className="lab-row-body">
                <Details result={result} />
                {result.verdict === "ok" &&
                  candidate !== "direct" &&
                  lab.state !== "running" && (
                    <div className="lab-best-actions">
                      <Button size="sm" onClick={() => onBuild(result, [node])}>
                        <Hammer data-icon="inline-start" />
                        {t("labBuildOne")}
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => onManual(result)}
                      >
                        <PencilRuler data-icon="inline-start" />
                        {t("labManual")}
                      </Button>
                    </div>
                  )}
              </div>
            )}
          </li>
        );
      })}
    </ol>
  );
}

function Bar({
  icon,
  label,
  value = 0,
  top,
}: {
  icon: React.ReactNode;
  label: string;
  value?: number;
  top: number;
}) {
  return (
    <span className="lab-bar">
      <span className="lab-bar-label">
        {icon}
        {label}
      </span>
      <bdi dir="ltr" className="lab-bar-value">
        {mbps(value)}
      </bdi>
      <span className="lab-bar-track" aria-hidden>
        <i style={{ transform: `scaleX(${Math.max(value / top, 0.01)})` }} />
      </span>
    </span>
  );
}

function Details({ result }: { result: LabResult }) {
  const t = useT();
  const m = result.metrics;
  const reason = labReason(result, t);
  // One scale for both directions, or a slow upload would look as full as a fast download.
  const peak =
    1.2 * Math.max(1, ...(m.upload_series ?? []), ...(m.download_series ?? []));
  const cpu = (v?: number) => (v === undefined ? "—" : `${Math.round(v)}%`);
  const facts: [string, string | undefined][] = [
    ["labSetup", ms(m.setup_ms)],
    ["labRTT", ms(m.rtt_ms)],
    ["labJitter", ms(m.jitter_ms)],
    ["labStability", percent(m.stability)],
    [
      "labLoss",
      percent(m.loss_percent === undefined ? undefined : m.loss_percent / 100),
    ],
    ["labUDPRTT", ms(m.udp_rtt_ms)],
    [
      "labCPU",
      m.cpu_entrance === undefined && m.cpu_destination === undefined
        ? undefined
        : `${cpu(m.cpu_entrance)} / ${cpu(m.cpu_destination)}`,
    ],
  ];
  const known = facts.filter(([, value]) => value !== undefined);
  return (
    <>
      {reason && <p className="lab-reason">{reason}</p>}
      {result.cleanup === "needs_attention" && (
        <p className="lab-reason" data-tone="warning">
          {t("labLeftover")}
        </p>
      )}
      {!reason && !known.length && (
        <p className="lab-reason">{t(labStatusKey(result))}</p>
      )}
      {(m.upload_series?.length ?? 0) > 1 && (
        <div className="lab-series" role="group" aria-label={t("labSeries")}>
          <figure>
            <figcaption>{t("labUpload")}</figcaption>
            <Sparkline whole max={peak} values={m.upload_series!} />
          </figure>
          {(m.download_series?.length ?? 0) > 1 && (
            <figure>
              <figcaption>{t("labDownload")}</figcaption>
              <Sparkline whole max={peak} values={m.download_series!} />
            </figure>
          )}
        </div>
      )}
      {known.length > 0 && (
        <dl className="lab-facts">
          {known.map(([label, value]) => (
            <div key={label}>
              <dt>{t(label)}</dt>
              <dd dir="ltr">{value}</dd>
            </div>
          ))}
        </dl>
      )}
    </>
  );
}
