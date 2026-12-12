import { useT } from "@/lib/i18n";
import { labGrade } from "./lab-model";

/** A score out of 100 as a ring in its grade's color. */
export function LabScore({
  value,
  size = "sm",
}: {
  value: number;
  size?: "sm" | "lg";
}) {
  const t = useT();
  return (
    <span
      className="lab-score"
      data-tone={labGrade(value)}
      data-size={size}
      role="img"
      aria-label={`${t("labScore")} ${value}`}
    >
      <svg viewBox="0 0 44 44" aria-hidden>
        <circle className="lab-score-track" cx="22" cy="22" r="19" />
        <circle
          className="lab-score-value"
          cx="22"
          cy="22"
          r="19"
          pathLength={100}
          strokeDasharray={`${value} 100`}
        />
      </svg>
      <span aria-hidden>{value}</span>
    </span>
  );
}
