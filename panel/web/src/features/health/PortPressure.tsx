import { useContext } from "react";
import type { Connection } from "@/lib/api";
import { CapacityPlan } from "./CapacityPlan";
import { Network, Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { LocaleContext, useT } from "@/lib/i18n";
import { number } from "@/lib/format";
import { useOnDemand } from "../operations/hooks";
import type { PortReport } from "../operations/types";
import { stamp } from "./format";
import { portLevel } from "./pressure";
import { Meter } from "./Indicators";

export function PortPressure({ row }: { row: Connection }) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { value, error, busy, load } = useOnDemand<PortReport>(
    "health/snat?owner=" + encodeURIComponent(row.id),
  );
  const peak = value?.peaks[0];
  const level =
    peak && value ? portLevel(peak.used, value.reference).level : "normal";
  return (
    <section className="tunnel-tool min-w-0" aria-busy={busy}>
      <header>
        <div className="flex items-center gap-2 text-sm font-semibold">
          <Network className="size-4 text-muted-foreground" />
          {t("portPressure")}
        </div>
        <Button variant="outline" size="sm" disabled={busy} onClick={load}>
          {busy && <Loader2 className="animate-spin" />}
          {t("portScan")}
        </Button>
      </header>
      <p className="text-xs leading-relaxed text-muted-foreground">
        {t("portScope")}
      </p>
      {row.snat_pool && (
        <p className="text-xs leading-relaxed wrap-anywhere">
          {t("sourcePool")} ·{" "}
          <bdi dir="ltr" className="font-mono">
            {row.snat_pool.join(" · ")}
          </bdi>
        </p>
      )}
      {error && (
        <p role="alert" className="field-error">
          {error}
        </p>
      )}
      {value &&
        !error &&
        (value.status !== "ok" ? (
          <p role="status" className="text-sm text-(--warning-text)">
            {t("portScan_" + value.status)}
          </p>
        ) : (
          <>
            {level !== "normal" && (
              <p
                role="alert"
                className={
                  "rounded-lg border p-3 text-sm font-medium leading-relaxed " +
                  (level === "critical"
                    ? "text-(--destructive-text)"
                    : "text-(--warning-text)")
                }
              >
                {t(level === "critical" ? "portCritical" : "portWarning")}{" "}
                {t("portAdvice")}
              </p>
            )}
            {!peak && <p className="text-sm">{t("portNone")}</p>}
            {peak &&
              level === "normal" &&
              peak.used >= value.reference * 0.7 && (
                <p role="status" className="text-sm text-(--warning-text)">
                  {t("capacityEarly")}
                </p>
              )}
            <ol className="grid min-w-0 divide-y">
              {value.peaks.map((group) => {
                const { percent } = portLevel(group.used, value.reference);
                const label =
                  group.protocol.toUpperCase() + " · " + group.endpoint;
                return (
                  <li
                    key={label + group.source}
                    className="grid min-w-0 gap-2 py-3 first:pt-0 last:pb-0"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-1 text-sm font-semibold">
                      <bdi
                        dir="ltr"
                        className="min-w-0 font-mono text-xs wrap-anywhere"
                      >
                        {label}
                      </bdi>
                      <bdi dir="ltr" className="tabular-nums">
                        {number(percent, locale, 1)}%
                      </bdi>
                    </div>
                    <Meter
                      value={Math.min(percent, 100)}
                      label={label + " · " + group.source}
                      warn={80}
                    />
                    <div className="flex flex-wrap justify-between gap-1 text-xs text-muted-foreground">
                      <bdi
                        dir="ltr"
                        className="min-w-0 font-mono wrap-anywhere"
                      >
                        SNAT · {group.source}
                      </bdi>
                      <bdi dir="ltr" className="tabular-nums">
                        {number(group.used, locale)} /{" "}
                        {number(value.reference, locale)}
                      </bdi>
                    </div>
                  </li>
                );
              })}
            </ol>
            <p className="text-xs leading-relaxed text-muted-foreground">
              {t("portEstimate")} ·{" "}
              {t("portGroups").replace("{n}", String(value.groups))} ·{" "}
              <time dateTime={value.time}>{stamp(value.time, locale)}</time>
            </p>
          </>
        ))}
      <CapacityPlan row={row} />
    </section>
  );
}
