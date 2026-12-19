import type { ReactNode } from "react";

type Metric = {
  label: string;
  value: ReactNode;
  highlight?: boolean;
};

/** Keep the reading order and dividers in sync in both locales. */
export function MetricStrip({
  label,
  items,
}: {
  label: string;
  items: [Metric, Metric, Metric];
}) {
  return (
    <dl
      aria-label={label}
      className="@container grid grid-cols-3 divide-x rounded-xl border bg-muted/40"
    >
      {items.map((item) => (
        <div
          key={item.label}
          className="flex min-w-0 flex-col gap-1 px-1 py-2.5 text-center @sm:px-3"
        >
          <dt className="text-xs leading-relaxed text-muted-foreground">
            {item.label}
          </dt>
          <dd
            className="mt-auto text-sm font-semibold tabular-nums wrap-anywhere @sm:text-base"
            style={
              item.highlight ? { color: "var(--warning-text)" } : undefined
            }
          >
            {item.value}
          </dd>
        </div>
      ))}
    </dl>
  );
}
