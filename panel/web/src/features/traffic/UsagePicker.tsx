// Which connection the details are about: a list beside them on wide screens,
// a select with previous and next on narrow ones. Both follow the saved order.
import { useContext, useState } from "react";
import { ChevronLeft, ChevronRight, Search } from "lucide-react";
import { ActionButton } from "@/components/help";
import { Choice } from "@/components/shared";
import { Input } from "@/components/ui/input";
import { groupItems } from "@/lib/connection-groups";
import { trafficBytes } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { cycleTotal, matchesQuery, type UsageRow } from "./usage-row";

export function UsagePicker({
  rows,
  selected,
  onSelect,
}: {
  rows: UsageRow[];
  selected: string;
  onSelect: (id: string) => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const [query, setQuery] = useState("");
  const groups = groupItems(
    rows.filter((r) => matchesQuery(r, query)),
    (r) => (r.state === "removed" ? undefined : r.engine),
  );
  // The select and its buttons walk the same sequence as the list.
  const sequence = groupItems(rows, (r) =>
    r.state === "removed" ? undefined : r.engine,
  ).flatMap((g) => g.items);
  const at = sequence.findIndex((r) => r.id === selected);
  const step = (by: number) => {
    const to = sequence[at + by];
    return (
      <ActionButton
        variant="outline"
        size="icon"
        label={t(by < 0 ? "usagePreviousItem" : "usageNextItem")}
        disabled={!to}
        onClick={() => to && onSelect(to.id)}
      >
        {by < 0 ? (
          <ChevronLeft className="rtl:rotate-180" />
        ) : (
          <ChevronRight className="rtl:rotate-180" />
        )}
      </ActionButton>
    );
  };
  return (
    <>
      <div className="usage-pick-row">
        {step(-1)}
        <div className="min-w-0 flex-1">
          <Choice
            id="usage-resource"
            label={t("trackedResource")}
            labelHidden
            value={selected}
            onChange={onSelect}
            choices={sequence.map((r) => ({
              value: r.id,
              label: [
                r.name,
                r.port,
                r.state !== "on" && t(`usageState_${r.state}`),
              ]
                .filter(Boolean)
                .join(" · "),
            }))}
          />
        </div>
        {step(1)}
      </div>
      <aside className="usage-picker surface" aria-label={t("usagePick")}>
        <div className="connection-search max-w-none">
          <Search
            aria-hidden
            className="pointer-events-none absolute start-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground"
          />
          <Input
            aria-label={t("search")}
            placeholder={t("usageSearch")}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="ps-9"
          />
        </div>
        <div className="usage-pick-list">
          {groups.map(({ group, items }) => (
            <section key={group} aria-label={t(`group_${group}`)}>
              <h3>{t(`group_${group}`)}</h3>
              <ul>
                {items.map((r) => (
                  <li key={r.id}>
                    <button
                      type="button"
                      aria-current={r.id === selected || undefined}
                      data-usage-state={r.state}
                      onClick={() => onSelect(r.id)}
                    >
                      <span className="usage-dot" aria-hidden />
                      <span className="usage-pick-name">
                        <bdi>{r.name}</bdi>
                        <small>
                          {r.state !== "on" && (
                            <>
                              {t(`usageState_${r.state}`)}
                              {" · "}
                            </>
                          )}
                          <bdi dir="ltr">{r.port || r.id}</bdi>
                          {r.policy?.label && (
                            <>
                              {" · "}
                              <bdi>{r.policy.label}</bdi>
                            </>
                          )}
                        </small>
                      </span>
                      <bdi dir="ltr" className="usage-pick-total">
                        {r.counter ? trafficBytes(cycleTotal(r), locale) : "—"}
                      </bdi>
                    </button>
                  </li>
                ))}
              </ul>
            </section>
          ))}
          {!groups.length && (
            <p className="usage-pick-none">{t("usageNoMatch")}</p>
          )}
        </div>
      </aside>
    </>
  );
}
