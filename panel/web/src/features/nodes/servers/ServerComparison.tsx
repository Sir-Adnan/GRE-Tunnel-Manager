import { useContext, useState } from "react";
import { ChartColumn, ChevronDown } from "lucide-react";
import { LocaleContext, useT } from "@/lib/i18n";
import { number } from "@/lib/format";
import { Meter } from "@/features/health/Indicators";
import { stamp } from "@/features/health/format";
import { useHealthView } from "@/features/operations/hooks";
import type { ServerRow } from "./server-model";
import { comparison, measures, type Measure } from "./comparison";

type Props = { rows: ServerRow[]; open: (node: ServerRow["node"]) => void };
const labels = {
  cpu: "nodeCpu",
  memory: "nodeMemory",
  flows: "nodeFlows",
  loss: "compareLoss",
};

function Measurements({ rows, open }: Props) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const [metric, setMetric] = useState<Measure>("flows");
  const { value, error } = useHealthView();
  const [initial] = useState(() => Date.now());
  const now =
    Math.max(
      ...[value?.time, rows.find((row) => row.node.local)?.node.last_seen].map(
        (time) => Date.parse(time ?? "") || 0,
      ),
    ) || initial;
  const sorted = comparison(rows, metric, now, value?.host);
  return (
    <div className="grid min-w-0 gap-3">
      <p className="text-xs leading-relaxed text-muted-foreground">
        {t("compareHint")}
      </p>
      {error && <p className="field-error">{error}</p>}
      <div
        role="group"
        aria-label={t("sortBy")}
        className="grid grid-cols-2 gap-1 rounded-xl bg-muted p-1 @lg:grid-cols-4"
      >
        {measures.map((key) => (
          <button
            type="button"
            key={key}
            className="min-h-10 rounded-lg px-2 text-xs font-medium aria-pressed:bg-background aria-pressed:shadow-sm"
            aria-pressed={metric === key}
            onClick={() => setMetric(key)}
          >
            {t(labels[key])}
          </button>
        ))}
      </div>
      <ul className="grid min-w-0 divide-y">
        {sorted.map(({ node, seen, stale, values, down }) => (
          <li
            key={node.id}
            className="grid min-w-0 items-center gap-3 py-3 @3xl:grid-cols-[minmax(10rem,1fr)_2fr]"
          >
            <div className="grid min-w-0 gap-0.5">
              <button
                type="button"
                onClick={() => open(node)}
                className="w-fit max-w-full text-start text-sm font-semibold wrap-anywhere hover:underline"
              >
                <bdi>{node.name}</bdi>
              </button>
              <span className="text-xs text-muted-foreground">
                {stale && (
                  <strong className="text-(--warning-text)">
                    {t("compareStale")} ·{" "}
                  </strong>
                )}
                {stamp(seen, locale)}
              </span>
              {down > 0 && (
                <span className="text-xs text-(--destructive-text)">
                  {t("compareDown").replace("{n}", String(down))}
                </span>
              )}
            </div>
            {!stale && (
              <dl className="grid min-w-0 grid-cols-2 gap-3 @lg:grid-cols-4">
                {measures.map((key) => {
                  const v = values[key];
                  return (
                    <div key={key} className="grid min-w-0 content-end gap-1">
                      <dt className="text-xs text-muted-foreground">
                        {t(labels[key])}
                      </dt>
                      <dd
                        className="text-sm font-semibold tabular-nums"
                        style={
                          key === metric
                            ? { color: "var(--primary-text)" }
                            : undefined
                        }
                      >
                        <bdi dir="ltr">
                          {v == null ? "—" : number(v, locale, 1) + "%"}
                        </bdi>
                      </dd>
                      {v == null ? (
                        <div className="h-1.5 rounded-full bg-muted" />
                      ) : (
                        <Meter
                          value={v}
                          warn={key === "loss" ? 1 : 80}
                          danger={key === "loss" ? 5 : 90}
                          label={node.name + " · " + t(labels[key])}
                        />
                      )}
                    </div>
                  );
                })}
              </dl>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}

export function ServerComparison(props: Props) {
  const t = useT();
  const [visible, setVisible] = useState(false);
  if (props.rows.filter((r) => r.node.status !== "revoked").length < 2)
    return null;
  return (
    <section className="grid min-w-0 gap-3 rounded-xl border bg-card px-4 py-2">
      <button
        className="flex min-h-10 items-center gap-2 text-start text-sm font-semibold"
        type="button"
        aria-expanded={visible}
        onClick={() => setVisible(!visible)}
      >
        <ChartColumn className="size-4 text-(--primary-text)" />
        {t("compareServers")}
        <ChevronDown
          className={"ms-auto size-4 " + (visible ? "rotate-180" : "")}
        />
      </button>
      {visible && <Measurements {...props} />}
    </section>
  );
}
