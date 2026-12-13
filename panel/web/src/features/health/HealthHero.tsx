// The top of Health: one sentence that says how things are, when they were
// last checked, and the average quality of every path.
import { useContext } from "react";
import { Check, Hourglass, TriangleAlert, X } from "lucide-react";
import { number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { useNow } from "@/features/operations/hooks";
import type { HealthView } from "@/features/operations/types";
import { isProblem } from "./filter";
import { duration, percent, uptimeTone } from "./format";
import { QualityFigures, QualityPill } from "./QualityPill";

/** Paths that need someone: their checks fail, or the firewall stops them. */
const needing = (view: HealthView, blocked: ReadonlySet<string>) =>
  view.owners.filter((o) => isProblem(o) || blocked.has(o.owner));

function Headline({
  view,
  blocked,
}: {
  view: HealthView;
  blocked: ReadonlySet<string>;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const { owners } = view.summary;
  const problems = needing(view, blocked);
  const up = view.owners.filter(
    (o) => o.status === "up" && !blocked.has(o.owner),
  ).length;
  const fill = (key: string) =>
    t(key)
      .replace("{up}", number(up, locale))
      .replace("{n}", number(owners, locale))
      .replace("{k}", number(problems.length, locale));
  if (!problems.length && view.line?.trouble)
    return <>{t(`hero_line_${view.line.trouble}`)}</>;
  if (!problems.length) return <>{fill(up ? "heroAllUp" : "heroWaiting")}</>;
  if (problems.length > 1) return <>{fill("heroProblems")}</>;
  const [before, after] = fill(
    blocked.has(problems[0].owner)
      ? "heroOneBlocked"
      : problems[0].status === "down"
        ? "heroOneDown"
        : "heroOneDegraded",
  ).split("{name}");
  return (
    <>
      {before}
      <bdi>{problems[0].name}</bdi>
      {after}
    </>
  );
}

export function HealthHero({
  view,
  blocked,
}: {
  view: HealthView;
  blocked: ReadonlySet<string>;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const { summary, settings } = view;
  const now = useNow(settings.enabled);
  const checked = view.owners
    .flatMap((o) => o.targets.map((x) => Date.parse(x.checked ?? "")))
    .filter((time) => !Number.isNaN(time));
  const last = checked.length ? Math.max(...checked) : undefined;
  const state = summary.down
    ? "down"
    : needing(view, blocked).length || view.line?.trouble
      ? "degraded"
      : summary.up
        ? "up"
        : "unknown";
  const Icon = {
    up: Check,
    degraded: TriangleAlert,
    down: X,
    unknown: Hourglass,
  }[state];
  const quality =
    summary.latency_ms != null
      ? {
          ping_ms: summary.latency_ms,
          jitter_ms: summary.jitter_ms,
          loss: summary.loss ?? 0,
          checks: 1,
        }
      : undefined;
  return (
    <section className="health-hero" data-status={state}>
      <span className="health-hero-icon" aria-hidden>
        {/* A new check sends one ring outwards. */}
        {settings.enabled && last && <i key={last} />}
        <Icon />
      </span>
      <div className="health-hero-text">
        <h2 aria-live="polite">
          <Headline view={view} blocked={blocked} />
        </h2>
        <p>
          {settings.enabled && last
            ? t("heroChecked")
                .replace(
                  "{t}",
                  duration(Math.max(0, (now - last) / 1000), locale),
                )
                .replace("{n}", number(settings.interval, locale))
            : t("healthWaiting")}
        </p>
      </div>
      <div className="health-hero-figures">
        {quality && (
          <div className="health-hero-quality">
            <span className="health-hero-label">
              {t("heroQuality")} <QualityPill quality={quality} />
            </span>
            <QualityFigures quality={quality} />
          </div>
        )}
        <dl className="quality-figures">
          {(
            [
              ["healthWindow24h", summary.uptime_24h],
              ["healthWindow7d", summary.uptime_7d],
            ] as const
          ).map(([key, value]) => (
            <div key={key}>
              <dt>
                {t("healthUptime")} {t(key)}
              </dt>
              <dd data-tone={uptimeTone(value)}>
                <bdi dir="ltr">{percent(value, locale)}</bdi>
              </dd>
            </div>
          ))}
        </dl>
      </div>
    </section>
  );
}
