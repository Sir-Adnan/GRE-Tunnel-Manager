import { useContext } from "react";
import { Button } from "@/components/ui/button";
import { MetricStrip } from "@/components/MetricStrip";
import { number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { useOnDemand } from "../operations/hooks";
import type { EventReport } from "../operations/types";
import { stamp } from "./format";

export function EventTotals() {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { value, error, busy, load } =
    useOnDemand<EventReport>("health/events");
  const metric = (key: string, n: number) => ({
    label: t(key),
    value: <bdi dir="ltr">{number(n, locale)}</bdi>,
  });
  return (
    <div className="grid gap-2">
      <Button
        variant="outline"
        size="sm"
        className="h-auto min-h-10 whitespace-normal"
        onClick={load}
        disabled={busy}
      >
        {t("ctReadTotals")}
      </Button>
      {error ? (
        <p role="alert" className="field-error">
          {error}
        </p>
      ) : (
        value &&
        (value.available ? (
          <>
            <p className="text-xs leading-relaxed text-muted-foreground">
              {t("ctLifetime")} · {stamp(value.time, locale)}
            </p>
            <MetricStrip
              label={t("ctReadTotals")}
              items={[
                metric("healthPacketDrops", value.drops),
                metric("healthEarlyDrops", value.early_drops),
                metric("healthInsertFailed", value.insert_failed),
              ]}
            />
          </>
        ) : (
          <p className="text-xs">{t("ctNoTotals")}</p>
        ))
      )}
    </div>
  );
}
