// The grade of a path as a word with its color, and the figures behind it.
import { useContext } from "react";
import { LocaleContext, useT } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import type { HealthQuality } from "@/features/operations/types";
import { milliseconds, percent } from "./format";
import { gradeQuality } from "./quality";

/** Ping, jitter and loss of the last hour as one sentence. */
function useQualityText(quality?: HealthQuality) {
  const t = useT();
  const locale = useContext(LocaleContext);
  if (!quality) return "";
  return [
    `${t("qualityPing")} ${milliseconds(quality.ping_ms, locale)}`,
    quality.jitter_ms != null &&
      `${t("qualityJitter")} ${milliseconds(quality.jitter_ms, locale)}`,
    `${t("qualityLoss")} ${percent(quality.loss, locale)}`,
  ]
    .filter(Boolean)
    .join(" · ");
}

export function QualityPill({
  quality,
  className,
}: {
  quality?: HealthQuality;
  className?: string;
}) {
  const t = useT();
  const text = useQualityText(quality);
  const graded = gradeQuality(quality);
  if (!graded) return null;
  return (
    <span
      className={cn("quality-pill", className)}
      data-grade={graded.grade}
      title={`${t("qualityHour")}: ${text}`}
    >
      <i aria-hidden>
        <b />
        <b />
        <b />
        <b />
      </i>
      {t(`quality_${graded.grade}`)}
    </span>
  );
}

/** The three figures with their names; the one that limits the grade stands out. */
export function QualityFigures({
  quality,
  className,
}: {
  quality?: HealthQuality;
  className?: string;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const limit = gradeQuality(quality)?.limit;
  const items = [
    ["ping", "qualityPing", milliseconds(quality?.ping_ms, locale)],
    ["jitter", "qualityJitter", milliseconds(quality?.jitter_ms, locale)],
    ["loss", "qualityLoss", percent(quality?.loss, locale)],
  ] as const;
  return (
    <dl className={cn("quality-figures", className)}>
      {items.map(([trait, key, value]) => (
        <div
          key={trait}
          data-grade={
            limit === trait ? gradeQuality(quality)?.grade : undefined
          }
        >
          <dt>{t(key)}</dt>
          <dd>
            <bdi dir="ltr">{value}</bdi>
          </dd>
        </div>
      ))}
    </dl>
  );
}
