// A quota as a bar. Its tone turns to warning near the limit (or when the
// pace fills it within three days) and to problem at the limit.
import { useT } from "@/lib/i18n";
import type { QuotaTone } from "./accounting";

export function QuotaMeter({
  percent,
  tone,
  name,
}: {
  percent: number;
  tone: QuotaTone;
  /** Whose quota it is, for screen readers in a list. */
  name?: string;
}) {
  const t = useT();
  return (
    <span
      className="quota-meter"
      data-tone={tone}
      role="progressbar"
      aria-label={name ? `${t("cycleQuota")}: ${name}` : t("cycleQuota")}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={Math.round(percent)}
    >
      <i style={{ inlineSize: `${percent}%` }} />
    </span>
  );
}
