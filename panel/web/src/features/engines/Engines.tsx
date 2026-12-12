// Tunnel engines: what is ready on this server, what can be added, and a
// check for newer versions.
import { useContext, useState } from "react";
import { Download } from "lucide-react";
import { PageTitle } from "@/components/shared";
import { Button } from "@/components/ui/button";
import type { Inventory } from "@/lib/api";
import { number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { EngineCard } from "./EngineCard";
import { EngineUpdates } from "./EngineUpdates";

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
  async function install(components: string[]) {
    setBusy(true);
    try {
      await run({ action: "install", components });
    } catch {
      /* global feedback */
    } finally {
      setBusy(false);
    }
  }
  const missing = inventory.components.filter((c) => !c.installed);
  const groups = [
    {
      title: "engineReady",
      list: inventory.components.filter((c) => c.installed),
    },
    { title: "engineAvailable", list: missing },
  ];
  return (
    <div className="page-stack">
      <PageTitle
        title={t("components")}
        description={t("componentsDesc")}
        action={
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
      <EngineUpdates run={run} />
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
                {list.map((component) => (
                  <EngineCard
                    key={component.id}
                    component={component}
                    profile={inventory.engine_profiles?.find(
                      (profile) => profile.id === component.id,
                    )}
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
