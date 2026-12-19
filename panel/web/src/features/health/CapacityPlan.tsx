import { useContext, useState } from "react";
import { TextField } from "@/components/shared";
import { LocaleContext, useT } from "@/lib/i18n";
import { number } from "@/lib/format";
import type { Connection } from "@/lib/api";
import { sourceCapacity } from "./capacity";
import { Meter } from "./Indicators";

export function CapacityPlan({ row }: { row: Connection }) {
  const [flows, setFlows] = useState("100000");
  const t = useT(),
    locale = useContext(LocaleContext);
  const plan = sourceCapacity(row, Number(flows));
  if (!sourceCapacity(row, 1)) return null;
  return (
    <details className="min-w-0 border-t pt-3">
      <summary className="cursor-pointer text-sm font-medium">
        {t("capacityTitle")}
      </summary>
      <div className="grid min-w-0 gap-3 pt-3">
        <TextField
          id="capacity-flows"
          label={t("capacityFlows")}
          type="number"
          min={1}
          max={1000000000}
          step={1}
          dir="ltr"
          value={flows}
          onChange={(e) => setFlows(e.target.value)}
        />
        {plan ? (
          <div className="grid min-w-0 gap-3" aria-live="polite">
            {(
              [
                ["capacityNow", plan.peak],
                ["capacityFailure", plan.failure],
              ] as const
            ).map(([key, value]) => (
              <div key={key} className="grid gap-1.5">
                <div className="flex flex-wrap items-center justify-between gap-1 text-sm">
                  <span>{t(key)}</span>
                  {value == null ? (
                    <span className="text-(--warning-text)">
                      {t("capacityNone")}
                    </span>
                  ) : (
                    <bdi dir="ltr" className="font-semibold tabular-nums">
                      {number(value, locale, 1)}%
                    </bdi>
                  )}
                </div>
                {value != null && (
                  <Meter
                    value={Math.min(100, value)}
                    label={t(key)}
                    warn={80}
                  />
                )}
              </div>
            ))}
            <p className="text-sm leading-relaxed">
              {t("capacityIPs")
                .replace("{n}", String(plan.sources))
                .replace("{need}", String(plan.recommended))}
            </p>
            {plan.recommended > 16 && (
              <p className="text-xs text-(--warning-text)">
                {t("capacityOver")}
              </p>
            )}
          </div>
        ) : (
          <p role="alert" className="field-error">
            {t("capacityInvalid")}
          </p>
        )}
        <p className="text-xs leading-relaxed text-muted-foreground">
          {t("capacityScope")}
        </p>
      </div>
    </details>
  );
}
