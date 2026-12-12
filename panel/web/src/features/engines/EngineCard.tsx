// One tunnel engine: its name, what it carries and its version, with the
// facts few people need behind one line. A version that needs attention says
// so on the card; an ordinary one does not.
import { Download } from "lucide-react";
import { EngineGlyph } from "@/components/shared";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import type { Component, EngineProfile } from "@/lib/api";
import { engineName } from "@/lib/format";
import { useT } from "@/lib/i18n";

const carries: Record<string, string> = {
  realm: "TCP / UDP",
  haproxy: "TCP / health checks / failover",
  frp: "TCP / WS / WSS / QUIC / KCP",
  rathole: "Noise NK / TCP / WS",
  backhaul: "TCP / mux / WS / WSS / UDP",
  gost: "TCP / TLS / WSS / gRPC / QUIC",
};

/** Compatibility states a person should act on. */
const doubtful = new Set(["unsupported", "mismatch", "unverified"]);

export function EngineCard({
  component,
  profile,
  busy,
  onInstall,
}: {
  component: Component;
  profile?: EngineProfile;
  busy: boolean;
  onInstall: () => void;
}) {
  const t = useT();
  const { id, installed, version, peer_version } = component;
  const state = component.compatibility || "unknown";
  return (
    <article className="engine-card" data-installed={installed || undefined}>
      <div className="engine-card-head">
        <span className="engine-card-icon">
          <EngineGlyph engine={id} />
        </span>
        <div className="min-w-0 flex-1">
          <h3>
            <bdi>{engineName(id)}</bdi>
          </h3>
          <p className="ltr-value">{carries[id] ?? "Kernel / TCP / UDP"}</p>
        </div>
        {installed ? (
          version && (
            <bdi
              dir="ltr"
              className="engine-version"
              title={t("engineVersion")}
            >
              {version}
            </bdi>
          )
        ) : (
          <Button
            variant="outline"
            size="sm"
            disabled={busy}
            aria-label={`${t("engineInstall")} ${engineName(id)}`}
            onClick={onInstall}
          >
            <Download data-icon="inline-start" />
            {t("engineInstall")}
          </Button>
        )}
      </div>
      {installed && doubtful.has(state) && (
        <p className="engine-card-note">{t(`compat_${state}`)}</p>
      )}
      {profile && (
        <details className="engine-facts">
          <summary>{t("adapterDetails")}</summary>
          <div>
            <p>{t(`versionPolicy_${id}`)}</p>
            <dl>
              {installed && (
                <div>
                  <dt>{t("compatibility")}</dt>
                  <dd>{t(`compat_${state}`)}</dd>
                </div>
              )}
              {peer_version && (
                <div>
                  <dt>frps</dt>
                  <dd>
                    <bdi dir="ltr">{peer_version}</bdi>
                  </dd>
                </div>
              )}
              <div>
                <dt>{t("configValidation")}</dt>
                <dd>{t(`validation_${profile.validation}`)}</dd>
              </div>
            </dl>
            <div className="flex flex-wrap gap-1.5">
              {profile.features.map((feature) => (
                <Badge variant="secondary" key={feature}>
                  {t(`feature_${feature}`)}
                </Badge>
              ))}
            </div>
            <ul>
              {profile.limitations.map((limit) => (
                <li key={limit}>{t(`limit_${limit}`)}</li>
              ))}
            </ul>
          </div>
        </details>
      )}
    </article>
  );
}
