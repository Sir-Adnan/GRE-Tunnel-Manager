import { useContext, useState } from "react";
import { ChartNoAxesColumn, Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { HelpTip } from "@/components/help";
import { LocaleContext, useT } from "@/lib/i18n";
import { number, trafficBytes } from "@/lib/format";
import { useOnDemand } from "../operations/hooks";
import type { FlowCounts } from "../operations/types";
import { stamp } from "./format";
import { flowRows } from "./pressure";

export function FlowDistribution({ owner }: { owner: string }) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { value, error, busy, load } = useOnDemand<FlowCounts>(
    "health/flows?owner=" + encodeURIComponent(owner),
  );
  const [byBytes, setByBytes] = useState(true);
  const bytes = (n?: number) => (n == null ? "—" : trafficBytes(n, locale));
  const data = value?.traffic && flowRows(value);
  return (
    <section className="tunnel-tool min-w-0" aria-busy={busy}>
      <header>
        <div className="flex items-center gap-2 text-sm font-semibold">
          <ChartNoAxesColumn className="size-4 text-muted-foreground" />
          {t("healthFlows")}
          <HelpTip>{t("healthFlowsHelp")}</HelpTip>
        </div>
        <Button variant="outline" size="sm" disabled={busy} onClick={load}>
          {busy && <Loader2 className="animate-spin" />}
          {t(value ? "refresh" : "healthFlowsLoad")}
        </Button>
      </header>
      {value && !data && <p className="field-error">{t("flowRefreshPanel")}</p>}
      {error && (
        <p role="alert" className="field-error">
          {error}
        </p>
      )}
      {!error && data && value && (
        <>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div
              className="inline-flex rounded-lg bg-muted p-1"
              role="group"
              aria-label={t("flowShare")}
            >
              {[true, false].map((mode) => (
                <Button
                  key={String(mode)}
                  size="sm"
                  variant={byBytes === mode ? "outline" : "ghost"}
                  aria-pressed={byBytes === mode}
                  onClick={() => setByBytes(mode)}
                >
                  {t(mode ? "flowVolume" : "flowNew")}
                </Button>
              ))}
            </div>
            <bdi dir="ltr" className="text-base font-semibold tabular-nums">
              {byBytes ? bytes(data.bytes) : number(value.total, locale)}
            </bdi>
          </div>
          <ul className="min-w-0 divide-y">
            {data.rows.map((row) => {
              const part = byBytes ? row.total : row.flows;
              const total = byBytes ? data.bytes : value.total;
              const share =
                part == null || !total
                  ? undefined
                  : Math.min(100, (100 * part) / total);
              return (
                <li
                  key={row.endpoint}
                  className="grid min-w-0 gap-2 py-3 first:pt-0 last:pb-0"
                >
                  <div className="flex flex-wrap items-center justify-between gap-1 text-sm">
                    <bdi
                      dir="ltr"
                      className="min-w-0 font-mono text-xs font-semibold wrap-anywhere"
                    >
                      {row.endpoint}
                    </bdi>
                    {row.maintenance && (
                      <span className="text-xs text-(--warning-text)">
                        {t(
                          row.maintenance === "off"
                            ? "targetStopped"
                            : "targetDraining",
                        )}
                      </span>
                    )}
                    <bdi dir="ltr" className="font-semibold tabular-nums">
                      {share == null ? "—" : number(share, locale, 1) + "%"}
                    </bdi>
                  </div>
                  <span className="flow-bar" aria-hidden>
                    <span style={{ inlineSize: (share ?? 0) + "%" }} />
                  </span>
                  <dl className="flex flex-wrap justify-between gap-x-3 gap-y-1 text-xs">
                    {[
                      [t("flowNew"), number(row.flows, locale)],
                      [t("flowOut"), bytes(row.out)],
                      [t("flowBack"), bytes(row.back)],
                    ].map(([label, n]) => (
                      <div
                        key={label}
                        className="flex flex-wrap items-baseline gap-x-1.5"
                      >
                        <dt className="text-muted-foreground">{label}</dt>
                        <dd>
                          <bdi dir="ltr" className="font-medium tabular-nums">
                            {n}
                          </bdi>
                        </dd>
                      </div>
                    ))}
                  </dl>
                </li>
              );
            })}
          </ul>
          <p className="text-xs leading-relaxed text-muted-foreground">
            {t("flowScope")} ·{" "}
            <time dateTime={value.time}>{stamp(value.time, locale)}</time>
          </p>
        </>
      )}
    </section>
  );
}
