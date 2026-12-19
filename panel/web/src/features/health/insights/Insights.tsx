import { useContext, useMemo, useState } from "react";
import { ChevronDown, Layers3, Search } from "lucide-react";
import { searchText } from "@/lib/search-text";
import { Input } from "@/components/ui/input";
import { Segmented } from "@/components/Segmented";
import { LocaleContext, useT } from "@/lib/i18n";
import type { Connection } from "@/lib/api";
import type { HealthView } from "../../operations/types";
import { LatencyHistory } from "../LatencyHistory";
import { Sparkline, StatusPill } from "../Indicators";
import { milliseconds, percent } from "../format";
import { Capacity } from "./Capacity";
import { destinationReport } from "./report";
import "./insights.css";

export default function Insights({
  view,
  connections,
  configure,
}: {
  view: HealthView;
  connections: Connection[];
  configure: () => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { groups, rows } = useMemo(
    () => destinationReport(view, connections),
    [view, connections],
  );
  const [group, setGroup] = useState(""),
    [open, setOpen] = useState(""),
    [query, setQuery] = useState(""),
    [filter, setFilter] = useState("all");
  const words = searchText(query).split(/\s+/);
  const matched = rows.filter(
    (r) =>
      (!groups.has(group) || r.group === group) &&
      words.every((word) => r.search.includes(word)),
  );
  const problems = matched.filter((r) => r.problem);
  const shown = filter === "all" ? matched : problems;
  return (
    <div className="pulse">
      <Capacity view={view} configure={configure} />
      {groups.size > 0 && (
        <section className="grid gap-3">
          <h3 className="text-sm font-semibold">{t("pulseGroups")}</h3>
          <div className="pulse-groups">
            {Array.from(groups, ([name, g]) => (
              <button
                type="button"
                key={name}
                aria-pressed={group === name}
                onClick={() => setGroup(group === name ? "" : name)}
              >
                <span className="flex items-center gap-2 font-semibold">
                  <Layers3 className="size-4" />
                  <bdi>{name}</bdi>
                </span>
                <span>
                  {t("pulseCoverage")
                    .replace("{n}", String(g.covered))
                    .replace("{m}", String(g.members))}
                </span>
                <span>
                  {t("pulseChecks")
                    .replace("{n}", String(g.up))
                    .replace("{m}", String(g.total))}
                </span>
              </button>
            ))}
          </div>
        </section>
      )}
      <section className="surface min-w-0 rounded-xl">
        <header className="flex flex-wrap items-center gap-3 border-b p-4">
          <div className="min-w-0 grow">
            <h3 className="text-sm font-semibold">{t("pulseTargets")}</h3>
            <p className="mt-1 text-xs text-muted-foreground">
              {t("pulseHelp")}
            </p>
          </div>
          <Segmented
            label={t("pulseTargets")}
            value={filter}
            onChange={setFilter}
            options={[
              {
                value: "all",
                label: t("healthFilterAll"),
                count: String(matched.length),
              },
              {
                value: "problems",
                label: t("healthFilterProblems"),
                count: String(problems.length),
              },
            ]}
          />
          <div className="relative min-w-0 grow sm:max-w-60">
            <Search className="pointer-events-none absolute start-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              type="search"
              className="ps-9"
              aria-label={t("pulseSearch")}
              placeholder={t("pulseSearch")}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
        </header>
        {!shown.length && (
          <p
            role="status"
            className="p-6 text-center text-sm text-muted-foreground"
          >
            {t("pulseEmpty")}
          </p>
        )}
        <div className="divide-y">
          {shown.map(
            ({ target: x, label, count, held, group, respondingPort }) => {
              const expanded = open === x.key;
              return (
                <div key={x.key}>
                  <button
                    type="button"
                    className="pulse-row"
                    aria-expanded={expanded}
                    onClick={() => setOpen(expanded ? "" : x.key)}
                  >
                    <span className="pulse-path">
                      <bdi dir="ltr" className="font-mono font-semibold">
                        {label}
                      </bdi>
                      <span className="text-xs text-muted-foreground">
                        <bdi>{x.name || x.owner}</bdi> · {x.kind.toUpperCase()}
                        {group && (
                          <>
                            {" "}
                            · <bdi>{group}</bdi>
                          </>
                        )}
                      </span>
                    </span>
                    <span className="grid justify-items-start gap-1">
                      <StatusPill status={x.status} />
                      {(count > 0 || held) && (
                        <span className="text-xs text-(--warning-text)">
                          {count > 0
                            ? t("pulseCount").replace("{n}", String(count))
                            : t("pulseHeld")}
                        </span>
                      )}
                    </span>
                    <Sparkline
                      points={x.recent ?? []}
                      label={t("pulseRecent")}
                    />
                    <span className="pulse-stats">
                      {[
                        [t("pulseLatest"), milliseconds(x.rtt_ms, locale)],
                        [t("healthUptime"), percent(x.uptime_24h, locale)],
                        [
                          t(
                            ["tcp", "tls", "http", "https"].includes(x.kind)
                              ? "pulseFailed"
                              : "latLoss",
                          ),
                          percent(x.loss_24h, locale),
                        ],
                      ].map(([title, value]) => (
                        <span key={title}>
                          <span>{title}</span>
                          <bdi dir="ltr">{value}</bdi>
                        </span>
                      ))}
                    </span>
                    <ChevronDown
                      aria-hidden
                      className="size-4 text-muted-foreground"
                    />
                  </button>
                  {expanded && (
                    <div className="px-3 pb-4 sm:px-5">
                      {respondingPort && (
                        <p className="mb-3 rounded-lg border bg-muted/30 p-3 text-body leading-relaxed">
                          {t("paEchoHint").replace(
                            "{port}",
                            String(respondingPort),
                          )}
                        </p>
                      )}
                      <LatencyHistory
                        target={x.key}
                        owner={x.owner}
                        timezone={view.timezone}
                      />
                    </div>
                  )}
                </div>
              );
            },
          )}
        </div>
      </section>
    </div>
  );
}
