import { useContext } from "react";
import { Activity, Database, Network, Repeat2, Settings2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { LocaleContext, useT } from "@/lib/i18n";
import { bitRate } from "@/lib/format";
import type { HealthView } from "../../operations/types";
import { percent, stamp } from "../format";
import { Meter } from "../Indicators";

export function Capacity({
  view,
  configure,
}: {
  view: HealthView;
  configure: () => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { signals: s, host, port_watch: w, settings } = view;
  const rate = (bps?: number) => (bps == null ? "—" : bitRate(bps / 8, locale));
  const repeated = Object.keys(s?.repeated ?? {}).length;
  const used =
    w?.status === "ok" ? (100 * (w.peak?.used ?? 0)) / 64512 : undefined;
  const portText = !settings.snat_watch
    ? t("pulseOff")
    : !w
      ? t("pulseWait")
      : w.status === "below"
        ? "< 70%"
        : percent(used, locale);
  return (
    <section className="pulse-grid" aria-label={t("pulseCapacity")}>
      <article data-warning={s?.conntrack_high}>
        <h3>
          <Database />
          conntrack
        </h3>
        <strong dir="ltr">{percent(host?.conntrack_percent, locale)}</strong>
        <Meter value={host?.conntrack_percent} label="conntrack" warn={75} />
        <p>
          {s?.conntrack_high ? (
            t("pulseCTWarning")
          ) : (
            <bdi dir="ltr">
              {host?.conntrack_count ?? "—"} / {host?.conntrack_max ?? "—"}
            </bdi>
          )}
        </p>
      </article>
      <article data-warning={w?.high}>
        <h3>
          <Network />
          SNAT{" "}
          <Button
            size="icon-sm"
            variant="ghost"
            className="ms-auto"
            aria-label={t("pulseWatch")}
            onClick={configure}
          >
            <Settings2 />
          </Button>
        </h3>
        <strong dir="auto">{portText}</strong>
        {used != null && <Meter value={used} label="SNAT" />}
        <p>
          {settings.snat_watch && (
            <>
              <bdi>{settings.snat_watch}</bdi> ·{" "}
              {stamp(w?.time, locale, view.timezone)}
              <br />
            </>
          )}
          {!w ? (
            t("pulsePortNote")
          ) : w.status === "ok" ? (
            w.peak ? (
              <bdi dir="ltr">
                {w.peak.protocol} · {w.peak.endpoint} · {w.peak.source}
              </bdi>
            ) : (
              t("pulseIdle")
            )
          ) : w.status === "below" ? (
            t("pulseBelow")
          ) : w.status === "ignored" ? (
            t("pulseIgnored")
          ) : (
            t("portScan_" + w.status)
          )}
        </p>
      </article>
      <article data-warning={!!s?.traffic}>
        <h3>
          <Activity />
          {t("pulseTraffic")}
        </h3>
        <strong dir="ltr">{rate(s?.rate_bps)}</strong>
        <p>
          {s?.traffic && <>{t("ntf_traffic-" + s.traffic)} · </>}
          {!s?.ready ? (
            t("pulseWarmup")
          ) : (
            <>
              {t("pulseBase")} · <bdi dir="ltr">{rate(s.baseline_bps)}</bdi>
            </>
          )}
        </p>
      </article>
      <article data-warning={repeated > 0}>
        <h3>
          <Repeat2 />
          {t("pulseFlaps")}
        </h3>
        <strong dir="ltr">{s && settings.enabled ? repeated : "—"}</strong>
        <p>{t("pulseFlapsHelp")}</p>
      </article>
    </section>
  );
}
