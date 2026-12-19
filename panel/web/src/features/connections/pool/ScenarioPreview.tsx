import { useMemo, useState, useRef } from "react";
import {
  ArrowRight,
  ArrowUp,
  CircleMinus,
  RotateCcw,
  TriangleAlert,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import type { Connection } from "@/lib/api";
import { useT } from "@/lib/i18n";
import type { HealthView } from "../../operations/types";
import { MaintenanceLabel } from "../MaintenanceLabel";
import { policyLabel } from "../nft-policy";
import { isStable } from "../form/affinity";
import { address } from "./analysis";
import { prepareScenario } from "./scenario";
import "./scenario.css";

function percent(share?: number) {
  if (share == null) return "—";
  if (share > 0 && share < 0.0001) return "<0.01%";
  return Number((share * 100).toFixed(2)) + "%";
}

function Comparison({
  label,
  value,
  current,
  detail,
}: {
  label: string;
  value: number | undefined;
  current: boolean;
  detail?: string;
}) {
  const t = useT();
  return (
    <div className="scenario-method" data-current={current}>
      <div className="scenario-line">
        <span>{label}</span>
        {current && <span className="scenario-current">{t("simCurrent")}</span>}
      </div>
      <div className="scenario-line">
        <bdi dir="ltr" className="scenario-number">
          {percent(value)}
        </bdi>
        {detail && <span className="scenario-note">{detail}</span>}
      </div>
      <div className="scenario-meter" aria-hidden>
        <div style={{ width: (value ?? 0) * 100 + "%" }} />
      </div>
    </div>
  );
}

export default function Scenario({
  row,
  health,
}: {
  row: Connection;
  health?: HealthView;
}) {
  const t = useT();
  // The parent keys this preview by ID and revision. Keep it independent of
  // inventory object identity and the health/traffic refresh cadence.
  const [plan] = useState(() => prepareScenario(row));
  const outcome = useRef<HTMLDivElement>(null);
  const [removed, setRemoved] = useState<number[]>([]);
  const result = useMemo(() => plan?.project(removed), [plan, removed]);
  if (!plan) return <p className="scenario-note p-3">{t("simUnsupported")}</p>;
  const stable = isStable(row.strategy);
  const hasBackup = row.targets.some((t) => t.backup && !t.maintenance);
  const settings = health?.settings;
  const automatic =
    row.enabled &&
    settings?.enabled &&
    settings.failover?.includes(row.id) &&
    !settings.ignore?.includes(row.id);
  const exclusions =
    health?.failover?.[row.id]?.excluded?.filter((i) =>
      plan.eligible.includes(i),
    ) ?? [];
  function toggle(position: number) {
    setRemoved((prev) =>
      prev.includes(position)
        ? prev.filter((i) => i !== position)
        : [...prev, position],
    );
  }
  return (
    <div className="scenario">
      <p className="scenario-note">{t("simHelp")}</p>
      <div className="scenario-actions">
        {hasBackup && (
          <Button
            type="button"
            variant="outline"
            className="h-auto min-h-11 whitespace-normal px-2.5 py-1 text-xs"
            onClick={() =>
              setRemoved(
                plan.eligible.filter((i) => !row.targets[i - 1].backup),
              )
            }
          >
            {t("simPrimaries")}
          </Button>
        )}
        {exclusions.length > 0 && (
          <Button
            type="button"
            variant="outline"
            className="h-auto min-h-11 whitespace-normal px-2.5 py-1 text-xs"
            onClick={() => setRemoved(exclusions)}
          >
            {t("simExcluded")}
          </Button>
        )}
        <Button
          type="button"
          variant="ghost"
          className="h-auto min-h-11 whitespace-normal px-2.5 py-1 text-xs"
          disabled={!removed.length}
          onClick={() => setRemoved([])}
        >
          <RotateCcw />
          {t("simReset")}
        </Button>
      </div>
      <div
        ref={outcome}
        tabIndex={-1}
        aria-live="polite"
        aria-atomic="true"
        className="scenario-outcome"
      >
        <div className="scenario-line">
          <strong>{t("simAvailability")}</strong>
          <bdi dir="ltr">
            {result?.count ?? 0} / {plan.eligible.length}
          </bdi>
        </div>
        {result?.backup && (
          <strong className="text-(--warning-text)">{t("simOnBackup")}</strong>
        )}
        <p className="scenario-note">{t("simMapping")}</p>
        <div className="scenario-compare">
          <Comparison
            label={t("source")}
            value={result?.source}
            current={row.strategy === "source"}
          />
          <Comparison
            label={t(row.strategy === "stable64" ? "stable64" : "stable")}
            value={result?.stable}
            current={stable}
            detail={
              result
                ? t("simBuckets").replace("{n}", String(result.lost))
                : undefined
            }
          />
        </div>
        {result && result.stableIPs !== result.stable && (
          <div className="scenario-line">
            <span>{t("simIPChange")}</span>
            <bdi dir="ltr">{percent(result.stableIPs)}</bdi>
          </div>
        )}
        {!result && (
          <div className="flex items-start gap-2 text-(--warning-text)">
            <TriangleAlert className="mt-1 size-4 shrink-0" />
            {t("simFallback")}
          </div>
        )}
      </div>
      <div className="scenario-line scenario-heading">
        <div className="grid min-w-0 flex-1">
          <strong>{t("simShare")}</strong>
          <span className="scenario-note">{policyLabel(row, t)}</span>
        </div>
        <Button
          variant="outline"
          type="button"

          className="min-h-11"
          onClick={() => {
            outcome.current?.focus({ preventScroll: true });
            outcome.current?.scrollIntoView({ block: "start" });
          }}
        >
          <ArrowUp />
          {t("simView")}
        </Button>
      </div>
      <div className="scenario-list" role="group" aria-label={t("simShare")}>
        {row.targets.map((target, i) => {
          const down = removed.includes(i + 1);
          const key = address(target, row);
          return (
            <button
              type="button"
              key={key}
              disabled={!!target.maintenance}
              aria-pressed={down}
              onClick={() => toggle(i + 1)}
            >
              <span className="scenario-index" aria-hidden>
                {down ? <CircleMinus className="size-4" /> : i + 1}
              </span>
              <span className="grid min-w-0 gap-1">
                <bdi className="scenario-address" dir="ltr">
                  {key}
                </bdi>
                <span className="scenario-note">
                  {target.maintenance ? (
                    <MaintenanceLabel target={target} />
                  ) : down ? (
                    <strong className="text-(--warning-text)">
                      {t("simDown")}
                    </strong>
                  ) : target.backup ? (
                    t("backupTarget") +
                    (result && !result.backup ? " · " + t("simStandby") : "")
                  ) : (
                    t("primaryTarget")
                  )}
                  {" · "}
                  {t("weight")} {target.weight}
                </span>
              </span>
              <span className="scenario-share">
                <span className="sr-only">{t("simBefore")}</span>
                <bdi dir="ltr">{percent(plan.before[i])}</bdi>
                <ArrowRight aria-hidden className="size-3.5 rtl:rotate-180" />
                <span className="sr-only">{t("simAfter")}</span>
                <bdi dir="ltr">{percent(result?.shares[i])}</bdi>
              </span>
            </button>
          );
        })}
      </div>
      <div className="scenario-note grid gap-1.5">
        {settings && !automatic && (
          <p className="text-(--warning-text)">{t("simAuto")}</p>
        )}
        {!stable && row.strategy !== "source" && (
          <p>{t(row.sticky_seconds ? "simMemory" : "simOnly")}</p>
        )}
        <p>{t("simExplain")}</p>
        <p>
          {t("simReturn")} {t("simAssume")}
        </p>
      </div>
    </div>
  );
}
