import { Download, ChevronRight, Activity } from "lucide-react";
import { EngineGlyph } from "@/components/shared";
import { Button } from "@/components/ui/button";
import type { Component } from "@/lib/api";
import { engineName } from "@/lib/format";
import { useT } from "@/lib/i18n";
import { releaseState, type Release, type EngineUse } from "./engine-model";

const carries: Record<string, string> = {
  realm: "TCP / UDP",
  haproxy: "TCP / SNI / HTTP",
  frp: "TCP / WS / WSS / QUIC / KCP",
  rathole: "Noise / TCP / WS / TLS",
  backhaul: "TCP / mux / WS / WSS / UDP",
  gost: "TCP / TLS / WS / gRPC / QUIC",
};
export function EngineCard({
  component: c,
  links,
  release,
  busy,
  onInstall,
  open,
}: {
  component: Component;
  links: EngineUse[];
  release?: Release;
  busy: boolean;
  onInstall: () => void;
  open: () => void;
}) {
  const t = useT(),
    active = links.filter((l) => l.active),
    targets = active.reduce((n, l) => n + l.targets, 0);
  const state = releaseState(c, release);
  const attention = ["unsupported", "mismatch", "unverified"].includes(
    c.compatibility || "",
  );
  return (
    <article className="engine-card" data-installed={c.installed || undefined}>
      <div className="engine-card-head">
        <span className="engine-card-icon">
          <EngineGlyph engine={c.id} />
        </span>
        <div className="min-w-0 flex-1">
          <h3>
            <bdi>{engineName(c.id)}</bdi>
          </h3>
          <p className="ltr-value">{carries[c.id] ?? "Kernel / TCP / UDP"}</p>
        </div>
        {c.installed ? (
          <bdi dir="ltr" className="engine-version" title={c.version}>
            {c.version || "—"}
          </bdi>
        ) : (
          <Button
            size="sm"
            variant="outline"
            disabled={busy}
            onClick={onInstall}
            aria-label={t("engineInstall") + " " + engineName(c.id)}
          >
            <Download />
            {t("engineInstall")}
          </Button>
        )}
      </div>
      {c.installed && (
        <div className="engine-use" data-active={!!active.length}>
          <Activity size={15} />
          {active.length
            ? t("engActive").replace("{n}", String(active.length))
            : t("engIdle")}
          {targets > 0 && (
            <span> · {t("engTargets").replace("{n}", String(targets))}</span>
          )}
        </div>
      )}
      {c.installed && attention && (
        <p className="engine-card-note">{t("compat_" + c.compatibility)}</p>
      )}
      <button
        type="button"
        className="engine-open"
        onClick={open}
        aria-label={t("engDetails") + " · " + engineName(c.id)}
        data-update={state === "engUpdate"}
      >
        <span>{state ? t(state) : t("engDetails")}</span>
        <ChevronRight className="size-4 shrink-0 rtl:rotate-180" />
      </button>
    </article>
  );
}
