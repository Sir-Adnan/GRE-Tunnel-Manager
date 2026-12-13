// The figures a route line carries: the live speed in a capsule that hangs
// from the line, and the destination's answer time with signal bars. A list
// without collection draws no capsule at all.
import { useContext } from "react";
import { HeartPulse } from "lucide-react";
import { Figure } from "@/components/Figure";
import { EmptyCapsule, RateCapsule } from "@/components/RateCapsule";
import { milliseconds } from "@/features/health/format";
import type { QualityGrade } from "@/features/health/quality";
import { SpeedPeek } from "@/features/traffic/SpeedPeek";
import { useLive } from "@/features/traffic/use-live";
import { LocaleContext, useT } from "@/lib/i18n";
import type { PingTone } from "./route-line";

/** The connection's live speed on its line; a press shows its last minute. */
export function RouteSpeed({ id, name }: { id: string; name: string }) {
  const t = useT();
  const { ready, rates } = useLive();
  const rate = ready ? rates[id] : undefined;
  if (!ready) return null;
  // Turned off or not tracked: the same place, empty, so a list keeps one rhythm.
  if (!rate) return <EmptyCapsule className="route-capsule is-empty" />;
  return (
    <SpeedPeek id={id} name={name}>
      <RateCapsule
        {...rate}
        action={t("speedOpen")}
        className="route-capsule"
      />
    </SpeedPeek>
  );
}

/**
 * The answer time as it looks on the line: green answers well, orange is
 * slow, red does not answer. The bars are the path's grade of the last hour,
 * as on the dashboard's map, so the color is never alone. Hidden from
 * readers: RouteLine says it in words once, whichever place a layout gives it.
 */
export function RoutePing({
  answer,
  grade,
  tone,
  className = "",
}: {
  answer?: number;
  grade?: QualityGrade;
  /** Nothing is drawn until a check says one. */
  tone?: PingTone;
  className?: string;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  if (!tone) return null;
  return (
    <span
      className={`route-answer ${className}`}
      data-ping={tone}
      title={
        grade
          ? `${t(`quality_${grade}`)} · ${t("routeAnswerHelp")}`
          : t("routeAnswerHelp")
      }
      aria-hidden
    >
      {tone === "down" ? (
        <>
          <HeartPulse />
          {t("healthDown")}
        </>
      ) : (
        <>
          <span className="quality-pill" data-grade={grade}>
            <i>
              <b />
              <b />
              <b />
              <b />
            </i>
          </span>
          <Figure>{milliseconds(answer, locale)}</Figure>
        </>
      )}
    </span>
  );
}
