// What to fix first: every path with a problem, the likely cause in words and
// the way to fix it. Healthy paths that feel bad (weak quality) follow.
import { useContext, useState } from "react";
import { ChevronRight, Stethoscope } from "lucide-react";
import { Button } from "@/components/ui/button";
import { EngineGlyph } from "@/components/shared";
import { DiagnoseDialog } from "@/features/diagnose/DiagnoseDialog";
import type { HealthOwner, HealthView } from "@/features/operations/types";
import { LocaleContext, useT } from "@/lib/i18n";
import { usePanelRoute } from "@/lib/use-panel-route";
import { causeOf, qualityNote, type Cause, type CauseContext } from "./cause";
import { isProblem, worstFirst } from "./filter";
import { duration } from "./format";
import { StatusPill } from "./Indicators";
import { explainedByLine } from "./line";
import { LineCard } from "./LineCard";
import { QualityPill } from "./QualityPill";
import { gradeQuality } from "./quality";

type Problem = { owner: HealthOwner; cause: Cause };

/** Problems worst first, then tunnels that wait and paths of weak quality. */
function problemsOf(
  owners: readonly HealthOwner[],
  context: CauseContext,
  line: HealthView["line"],
): Problem[] {
  const sorted = worstFirst(owners);
  const out: Problem[] = [];
  for (const owner of sorted) {
    const cause =
      causeOf(owner, context) ??
      (gradeQuality(owner.quality)?.grade === "weak"
        ? qualityNote(owner, context)
        : undefined);
    // The line's own card speaks for these.
    if (cause && !explainedByLine(owner.owner, cause, line))
      out.push({ owner, cause });
  }
  const urgent = (p: Problem) =>
    isProblem(p.owner) || p.cause.key === "firewallBlocked";
  return [...out.filter(urgent), ...out.filter((p) => !urgent(p))];
}

function CauseText({
  text,
  values,
}: {
  text: string;
  values: Cause["values"];
}) {
  // Addresses and names are isolated, so they keep their order in Persian.
  return text.split(/(\{[a-z]+\})/).map((part, i) => {
    const name = /^\{([a-z]+)\}$/.exec(part)?.[1];
    return name ? (
      <bdi key={i} className="font-medium text-foreground">
        {values[name] || "—"}
      </bdi>
    ) : (
      part
    );
  });
}

export function ProblemCards({
  owners,
  context,
  line,
  host,
  time,
  onShow,
}: {
  owners: readonly HealthOwner[];
  context: CauseContext;
  line: HealthView["line"];
  host: HealthView["host"];
  time: string;
  /** Opens the path's row in the list below. */
  onShow: (owner: string) => void;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const { navigate } = usePanelRoute();
  const [diagnosing, setDiagnosing] = useState<HealthOwner>();
  const problems = problemsOf(owners, context, line);
  if (!problems.length && !line?.trouble) return null;
  return (
    <section className="problem-section" aria-label={t("problemsTitle")}>
      <h3>{t("problemsTitle")}</h3>
      <ul className="problem-list">
        {line?.trouble && (
          <LineCard line={line} host={host} owners={owners} onShow={onShow} />
        )}
        {problems.map(({ owner, cause }) => {
          const { fix } = cause;
          const diagnosable =
            owner.engine === "gre" || /^F[0-9]{6}$/.test(owner.owner);
          return (
            <li
              key={owner.owner}
              className="problem-card"
              data-status={
                cause.key === "firewallBlocked" && owner.status === "up"
                  ? "degraded"
                  : owner.status
              }
            >
              <div className="problem-head">
                <span className="engine-icon">
                  <EngineGlyph engine={owner.engine} />
                </span>
                <span className="problem-name">
                  <button type="button" onClick={() => onShow(owner.owner)}>
                    <bdi>{owner.name}</bdi>
                  </button>
                  <span>
                    {isProblem(owner) || owner.status === "unknown" ? (
                      <StatusPill status={owner.status} />
                    ) : cause.key === "firewallBlocked" ? (
                      <span className="status-pill" data-status="degraded">
                        <span className="status-pill-dot" aria-hidden />
                        {t("cbForwardBlocked")}
                      </span>
                    ) : (
                      <QualityPill quality={owner.quality} />
                    )}
                    {isProblem(owner) && (
                      <small>
                        {t("healthOutageFor").replace(
                          "{d}",
                          duration(
                            (Date.parse(time) - Date.parse(owner.since)) / 1000,
                            locale,
                          ),
                        )}
                      </small>
                    )}
                  </span>
                </span>
              </div>
              <div className="problem-cause">
                <strong>{t(`cause_${cause.key}`)}</strong>
                <p>
                  <CauseText
                    text={t(`cause_${cause.key}Help`)}
                    values={cause.values}
                  />
                </p>
              </div>
              <div className="problem-actions">
                {fix && (
                  <Button
                    size="sm"
                    onClick={() => navigate(fix.page, fix.params)}
                  >
                    {t(fix.label)}
                    <ChevronRight
                      data-icon="inline-end"
                      className="rtl:rotate-180"
                    />
                  </Button>
                )}
                {diagnosable && (
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => setDiagnosing(owner)}
                  >
                    <Stethoscope data-icon="inline-start" />
                    {t("diagOpen")}
                  </Button>
                )}
              </div>
            </li>
          );
        })}
      </ul>
      <DiagnoseDialog
        key={diagnosing?.owner}
        owner={diagnosing?.owner}
        name={diagnosing?.name}
        onClose={() => setDiagnosing(undefined)}
      />
    </section>
  );
}
