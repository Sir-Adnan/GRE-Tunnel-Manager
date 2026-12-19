import { useState } from "react";
import { Layers3, Clock3 } from "lucide-react";
import { Choice } from "@/components/shared";
import { MetricStrip } from "@/components/MetricStrip";
import { useT } from "@/lib/i18n";
import { endpoint, type Connection } from "@/lib/api";
import { AffinityPreview } from "../form/AffinityPreview";
import { PoolDiff } from "../form/PoolDiff";
import { impact, wallTime, type Draft } from "./plan";
export function GroupReview({
  rows,
  draft,
  safe,
  onSafe,
}: {
  rows: Connection[];
  draft: Draft;
  safe: number;
  onSafe: (n: number) => void;
}) {
  const t = useT(),
    items = impact(rows, draft),
    w = draft.window;
  const [expanded, setExpanded] = useState(items[0]?.before.id);
  const changed = items.filter(
    ({ before, after }) => before.strategy !== after.strategy,
  );
  return (
    <div className="grid min-w-0 gap-4">
      <div className="flex flex-wrap items-center gap-2 text-sm font-semibold">
        <Layers3 className="size-4 text-(--primary-text)" />
        {t(
          draft.mode === "dissolve"
            ? "dgDissolve"
            : draft.mode === "template"
              ? "dgOnce"
              : draft.mode === "cancel"
                ? "dgCancelWindow"
                : "dgImpact",
        )}{" "}
        <bdi>{draft.name || draft.previous}</bdi>
      </div>
      <MetricStrip
        label={t("dgImpact")}
        items={[
          { label: t("dgAffected"), value: items.length },
          {
            label: t("dgLive"),
            value: items.filter((item) => item.before.enabled).length,
          },
          {
            label: t("dgDetached"),
            value: items.filter((item) => !item.linked).length,
          },
        ]}
      />
      <p className="field-hint">
        {t(
          draft.mode === "dissolve"
            ? "dgKeep"
            : draft.mode === "cancel"
              ? "dgResume"
              : draft.mode === "template"
                ? "dgOnceHint"
                : "dgReviewHint",
        )}
      </p>
      {changed.length > 0 && (
        <p className="rounded-lg border bg-muted/30 p-3 text-body text-(--warning-text)">
          {t("dgStrategyChange").replace("{n}", String(changed.length))}
        </p>
      )}
      {w && (
        <div className="flex flex-wrap items-center gap-2 text-xs font-medium text-(--warning-text)">
          <Clock3 className="size-4" />
          <bdi dir="ltr">
            {endpoint(draft.targets[w.index].ip, draft.targets[w.index].port)}
          </bdi>
          <bdi dir="ltr">
            {wallTime(w.start).replace("T", " ")} →{" "}
            {wallTime(w.end).replace("T", " ")}
          </bdi>
        </div>
      )}
      <div className="divide-y rounded-xl border">
        {items.map(({ before, after, linked }) => {
          const opened = expanded === before.id;
          return (
            <div key={before.id} className="min-w-0">
              <button
                type="button"
                className="flex min-h-12 w-full cursor-pointer flex-wrap items-center justify-between gap-2 px-3 py-2 text-start text-sm hover:bg-muted"
                aria-expanded={opened}
                onClick={() => setExpanded(opened ? "" : before.id)}
              >
                <span className="min-w-0 font-medium wrap-anywhere">
                  <bdi>{before.name}</bdi> ·{" "}
                  <bdi dir="ltr">
                    {before.protocol.toUpperCase()} {before.ports}
                  </bdi>
                </span>
                <span className="text-xs text-(--primary-text)">
                  {t(
                    !linked
                      ? "dgDetach"
                      : draft.mode === "template"
                        ? "dgOnce"
                        : before.destination_group
                          ? "dgMember"
                          : "dgJoin",
                  )}{" "}
                  {opened ? "−" : "+"}
                </span>
              </button>
              {opened && (
                <div className="grid min-w-0 gap-3 p-3 pt-0">
                  <PoolDiff before={before} value={after} />
                  <AffinityPreview before={before} value={after} />
                </div>
              )}
            </div>
          );
        })}
      </div>
      <Choice
        id="dg-safe"
        label={t("dgSafe")}
        value={String(safe)}
        onChange={(v) => onSafe(Number(v))}
        choices={[0, 2, 5, 10, 30].map((m) => ({
          value: String(m),
          label: m ? t("dgMinutes").replace("{n}", String(m)) : t("off"),
        }))}
      />
      <p className="field-hint">{t("dgGuard")}</p>
    </div>
  );
}
