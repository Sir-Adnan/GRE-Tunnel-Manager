// One card per customer label: what their connections moved in the chosen
// period and this cycle, the cost, and a short report to send them.
import { useContext } from "react";
import { ArrowUpRight, Check, Copy, Download, UserRound } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Segmented } from "@/components/Segmented";
import { HelpTip } from "@/components/help";
import type { Metrics, UsageView } from "@/lib/api";
import { money, number, trafficBytes } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { useCopyText } from "@/lib/use-copy-text";
import { customers, type Customer } from "./customers";
import { downloadCSV } from "./accounting";
import { usageCost, usageRanges, type UsageRange } from "./usage-chart";
import type { TrafficResource } from "./resources";

export function CustomersView({
  metrics,
  resources,
  view,
  range,
  onRange,
  onDetails,
}: {
  metrics: Metrics;
  resources: TrafficResource[];
  view?: UsageView;
  range: UsageRange;
  onRange: (range: UsageRange) => void;
  onDetails: (id: string) => void;
}) {
  const t = useT();
  const { price = 0, currency } = metrics.settings;
  const groups = customers(resources, metrics, view);
  const named = groups.some((g) => g.label);
  const largest = Math.max(1, ...groups.map((g) => g.range));
  function exportCSV() {
    downloadCSV("tunnel-customers.csv", [
      [
        "Customer",
        "Connections",
        `Received bytes (${range})`,
        `Sent bytes (${range})`,
        `Total bytes (${range})`,
        "Total bytes (cycle)",
        `Cost (${range})`,
        "Currency",
      ],
      ...groups.map((g) => [
        g.label,
        g.items.map((i) => i.name).join("; "),
        g.received,
        g.sent,
        g.range,
        g.cycle,
        price ? usageCost(g.range, price).toFixed(2) : "",
        price ? currency || "" : "",
      ]),
    ]);
  }
  return (
    <section className="customers" aria-labelledby="customers-title">
      <header className="usage-board-head">
        <div className="flex items-center gap-1">
          <h2 id="customers-title" className="text-base font-semibold">
            {t("customersTitle")}
          </h2>
          <HelpTip>{t("customersHelp")}</HelpTip>
        </div>
        <div className="usage-chart-tools">
          <Segmented
            label={t("usageRange")}
            value={range}
            onChange={(v) => onRange(v as UsageRange)}
            options={usageRanges.map((r) => ({
              value: r,
              label: t(`usageRange_${r}`),
            }))}
          />
          <Button
            variant="outline"
            onClick={exportCSV}
            disabled={!groups.length}
          >
            <Download data-icon="inline-start" />
            {t("exportCSV")}
          </Button>
        </div>
      </header>
      {groups.length > 0 && !named && (
        <p className="usage-note">{t("customersNoLabels")}</p>
      )}
      {!groups.length && <p className="usage-empty">{t("customersEmpty")}</p>}
      <ul className="customer-grid">
        {groups.map((g) => (
          <li key={g.label || "none"}>
            <CustomerCard
              customer={g}
              share={g.range / largest}
              range={range}
              price={price}
              currency={currency}
              onDetails={onDetails}
            />
          </li>
        ))}
      </ul>
    </section>
  );
}

function CustomerCard({
  customer: g,
  share,
  range,
  price,
  currency,
  onDetails,
}: {
  customer: Customer;
  share: number;
  range: UsageRange;
  price: number;
  currency?: string;
  onDetails: (id: string) => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const bytes = (v: number) => trafficBytes(v, locale);
  const name = g.label || t("unassignedCustomer");
  const cost = price ? money(usageCost(g.range, price), currency, locale) : "";
  const report = [
    `${t("customerReport")} · ${name}`,
    `${t("customerPeriod")}: ${t(`usageRange_${range}`)}`,
    ...g.items.map((i) => `• ${i.name}: ${bytes(i.range)}`),
    `${t("total")}: ${bytes(g.range)}`,
    ...(cost ? [`${t("usageCost")}: ${cost}`] : []),
  ].join("\n");
  const { status, copy } = useCopyText(report);
  const figures: [string, string, boolean?][] = [
    [t("received"), bytes(g.received)],
    [t("sent"), bytes(g.sent)],
    [t("cycleTotals"), bytes(g.cycle)],
  ];
  if (g.percent !== undefined)
    figures.push([
      t("customerFullest"),
      `${number(g.percent, locale)}%`,
      g.percent >= 80,
    ]);
  return (
    <article className="customer-card surface">
      <header>
        <span className="customer-mark" aria-hidden>
          {g.label ? g.label.trim().charAt(0).toUpperCase() : <UserRound />}
        </span>
        <div className="min-w-0">
          <h3>
            <bdi>{name}</bdi>
          </h3>
          <p>
            {g.items.length === 1
              ? t("customerConnection")
              : t("customerConnections").replace(
                  "{n}",
                  number(g.items.length, locale),
                )}
          </p>
        </div>
        <Button
          variant="ghost"
          size="sm"
          aria-label={`${t("customerCopy")}: ${name}`}
          onClick={() => void copy()}
        >
          {status === "copied" ? (
            <Check data-icon="inline-start" />
          ) : (
            <Copy data-icon="inline-start" />
          )}
          <span aria-live="polite">{t(status || "customerCopy")}</span>
        </Button>
      </header>
      <p className="customer-total">
        <bdi dir="ltr">{bytes(g.range)}</bdi>
        {cost && <bdi className="usage-chart-cost">{cost}</bdi>}
      </p>
      <span className="usage-share customer-share" aria-hidden>
        <span style={{ inlineSize: `${100 * share}%` }} />
      </span>
      <dl>
        {figures.map(([label, value, warn]) => (
          <div key={label} data-tone={warn ? "warn" : undefined}>
            <dt>{label}</dt>
            <dd>
              <bdi dir="ltr">{value}</bdi>
            </dd>
          </div>
        ))}
      </dl>
      <ul>
        {g.items.map((i) => (
          <li key={i.id}>
            <button type="button" onClick={() => onDetails(i.id)}>
              <bdi className="truncate">{i.name}</bdi>
              <bdi dir="ltr">{bytes(i.range)}</bdi>
              <ArrowUpRight aria-hidden />
            </button>
          </li>
        ))}
      </ul>
    </article>
  );
}
