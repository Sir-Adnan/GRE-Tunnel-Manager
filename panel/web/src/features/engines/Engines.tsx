// Tunnel engines: what is ready on this server, what can be added, and a
// check for newer versions.
import { useContext, useState } from "react";
import { Download, RefreshCw } from "lucide-react";
import { PageTitle } from "@/components/shared";
import { Button } from "@/components/ui/button";
import { api, type Inventory } from "@/lib/api";
import { number } from "@/lib/format";
import { LocaleContext, useT, errorMessage } from "@/lib/i18n";
import { EngineCard } from "./EngineCard";
import { EngineDetails } from "./EngineDetails";
import { needsReview, uses, type Release } from "./engine-model";
import { HelpTip } from "@/components/help";
import { stamp } from "../health/format";

export function Engines({
  inventory,
  run,
}: {
  inventory: Inventory;
  run: (request: unknown) => Promise<void>;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const [busy, setBusy] = useState(false);
  const [selected, setSelected] = useState("");
  const [filter, setFilter] = useState<"all" | "active" | "review">("all");
  const [error, setError] = useState("");
  const [releases, setReleases] = useState<Release[]>([]);
  const current = inventory.components.find((c) => c.id === selected);
  const checked = releases[0]?.checked;
  const pick = (id: string) => releases.find((r) => r.id === id);
  async function check() {
    setBusy(true);
    setError("");
    try {
      setReleases(await api<Release[]>("engines/releases"));
    } catch (e) {
      setError(errorMessage(e));
      setReleases([]);
    } finally {
      setBusy(false);
    }
  }
  async function apply(row: Release, rollback: boolean) {
    setBusy(true);
    setError("");
    try {
      await run({
        action: rollback ? "engine-rollback" : "engine-update",
        components: [row.id],
        engine_revision: rollback ? row.history?.revision : row.revision,
      });
      setSelected("");
      setReleases([]);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }
  async function install(components: string[]) {
    setBusy(true);
    setError("");
    try {
      await run({ action: "install", components });
      setReleases([]);
    } catch {
      /* global feedback */
    } finally {
      setBusy(false);
    }
  }
  const missing = inventory.components.filter((c) => !c.installed);
  const rows = inventory.components.map((c) => {
    const links = uses(inventory, c.id);
    return {
      c,
      links,
      active: links.some((l) => l.active),
      review: needsReview(c, links, pick(c.id)),
    };
  });
  const shown = rows.filter((row) => filter === "all" || row[filter]);
  const filters = [
    ["all", "engAll", rows.length],
    ["active", "engRunning", rows.filter((row) => row.active).length],
    ["review", "engAttention", rows.filter((row) => row.review).length],
  ] as const;
  const groups = [
    {
      title: "engineReady",
      list: shown.filter(({ c }) => c.installed),
    },
    { title: "engineAvailable", list: shown.filter(({ c }) => !c.installed) },
  ];
  return (
    <div className="page-stack">
      <PageTitle
        title={t("components")}
        description={t("componentsDesc")}
        action={
          filter === "all" &&
          missing.length > 1 && (
            <Button
              variant="outline"
              disabled={busy}
              onClick={() => void install(missing.map((c) => c.id))}
            >
              <Download data-icon="inline-start" />
              {t(busy ? "working" : "engineInstallAll").replace(
                "{n}",
                number(missing.length, locale),
              )}
            </Button>
          )
        }
      />
      <section className="engine-tools">
        <div className="grid gap-1">
          <h2 className="flex items-center gap-2 text-sm font-semibold">
            {t("engineMaintenance")}
            <HelpTip>{t("engineMaintenanceHelp")}</HelpTip>
          </h2>
          <p role="status" className="text-xs leading-5 text-muted-foreground">
            {checked ? (
              <>
                {t("engChecked")} · <bdi>{stamp(checked * 1000, locale)}</bdi>
              </>
            ) : (
              t("engBefore")
            )}
          </p>
        </div>
        <Button variant="outline" disabled={busy} onClick={check}>
          <RefreshCw className={busy ? "motion-safe:animate-spin" : ""} />
          {t(busy ? "working" : "checkEngineUpdates")}
        </Button>
      </section>
      <div role="group" aria-label={t("engFilter")} className="engine-filters">
        {filters.map(([id, label, count]) => (
          <button
            type="button"
            key={id}
            aria-pressed={id === filter}
            onClick={() => setFilter(id)}
          >
            {t(label)} <bdi dir="ltr">{number(count, locale)}</bdi>
          </button>
        ))}
      </div>
      {!shown.length && (
        <p
          role="status"
          className="rounded-xl border border-dashed p-6 text-center text-sm text-muted-foreground"
        >
          {t(filter === "review" ? "engNothing" : "engIdle")}
        </p>
      )}
      {!current && error && (
        <p className="text-sm text-destructive" role="alert">
          {error}
        </p>
      )}
      {current && (
        <EngineDetails
          component={current}
          links={uses(inventory, current.id)}
          profile={inventory.engine_profiles?.find((p) => p.id === selected)}
          release={pick(current.id)}
          check={check}
          busy={busy}
          error={error}
          onClose={() => {
            setSelected("");
            setError("");
          }}
          apply={apply}
        />
      )}
      {groups.map(
        ({ title, list }) =>
          list.length > 0 && (
            <section key={title} className="engine-group">
              <h2>
                {t(title)}
                <span className="list-group-count">
                  <bdi dir="ltr">{number(list.length, locale)}</bdi>
                </span>
              </h2>
              <div className="engine-grid">
                {list.map(({ c: component, links }) => (
                  <EngineCard
                    key={component.id}
                    component={component}
                    links={links}
                    release={pick(component.id)}
                    open={() => setSelected(component.id)}
                    busy={busy}
                    onInstall={() => void install([component.id])}
                  />
                ))}
              </div>
            </section>
          ),
      )}
    </div>
  );
}
