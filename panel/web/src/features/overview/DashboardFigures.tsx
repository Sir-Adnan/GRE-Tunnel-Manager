// The dashboard's four figures: live traffic, connections, 24-hour health
// and what needs attention, each with a small drawing of what is behind the
// number. Each opens its page; attention leads to the list on this one.
import { useContext } from "react";
import {
  Activity,
  ArrowDown,
  ArrowUp,
  CircleAlert,
  CircleCheck,
  HeartPulse,
  Layers3,
} from "lucide-react";
import { Sparkline } from "@/components/Sparkline";
import { bitRate, number } from "@/lib/format";
import { refreshSeconds, useRefresh } from "@/lib/refresh";
import { minuteSamples } from "@/lib/sparkline";
import { LocaleContext, useT } from "@/lib/i18n";
import { percent, uptimeTone } from "@/features/health/format";
import type { HealthView } from "@/features/operations/types";
import { useLive } from "@/features/traffic/use-live";
import { hourlyMean } from "./figures";
import { Kpi, Segments } from "./Kpi";

type Navigate = (page: string, params?: Record<string, string>) => void;

/** Both directions on one line; a unit they share is said once. */
function Rates({ received, sent }: { received: number; sent: number }) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const down = bitRate(received, locale);
  const up = bitRate(sent, locale);
  const [figure, unit] = down.split(" ");
  const shared = up.endsWith(` ${unit}`);
  return (
    <span className="kpi-rates">
      <span data-way="in">
        <ArrowDown aria-hidden />
        <span className="sr-only">{t("received")} </span>
        <bdi dir="ltr">
          {figure}
          <span className={shared ? "sr-only" : undefined}> {unit}</span>
        </bdi>
      </span>
      <span data-way="out">
        <ArrowUp aria-hidden />
        <span className="sr-only">{t("sent")} </span>
        <bdi dir="ltr">{up}</bdi>
      </span>
    </span>
  );
}

function LiveTrafficFigure({ navigate }: { navigate: Navigate }) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const live = useLive();
  const { choice } = useRefresh("live");
  const received = live.total.received.at(-1);
  const sent = live.total.sent.at(-1);
  const series = live.total.received.map(
    (r, i) => r + (live.total.sent[i] ?? 0),
  );
  if (live.enabled === false)
    return (
      <Kpi
        icon={Activity}
        label={t("dashLiveTraffic")}
        value="—"
        detail={t("dashLiveOff")}
        tone="muted"
        onClick={() => navigate("traffic")}
      />
    );
  const ready = live.ready && received != null && sent != null;
  return (
    <Kpi
      icon={Activity}
      label={t("dashLiveTraffic")}
      value={ready ? bitRate(received + sent, locale) : "…"}
      detail={
        ready ? <Rates received={received} sent={sent} /> : t("dashLiveWaiting")
      }
      visual={
        <Sparkline
          values={series}
          samples={minuteSamples(refreshSeconds(choice))}
          className="is-wide"
        />
      }
      onClick={() => navigate("traffic")}
    />
  );
}

/** The first name, and how many more. */
function IssueNames({ names }: { names: readonly string[] }) {
  const t = useT();
  const locale = useContext(LocaleContext);
  return (
    <>
      <bdi>{names[0]}</bdi>
      {names.length > 1 &&
        ` ${t("dashIssuesMore").replace("{n}", number(names.length - 1, locale))}`}
    </>
  );
}

export function DashboardFigures({
  forwards,
  tunnels,
  running,
  tones,
  issues,
  health,
  navigate,
  onIssues,
}: {
  /** Enabled connections and configured tunnels: the services that should run. */
  forwards: number;
  tunnels: number;
  running: number;
  /** One state per service. */
  tones: readonly string[];
  issues: readonly { name: string; tone: "warn" | "problem" }[];
  health?: HealthView;
  navigate: Navigate;
  /** Show the list of what needs attention. */
  onIssues: () => void;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const monitoring = Boolean(health?.settings.enabled);
  const summary = health?.summary;
  const tone = uptimeTone(summary?.uptime_24h ?? null);
  const services = forwards + tunnels;
  const kinds = [
    forwards &&
      t(forwards === 1 ? "netOneConnection" : "netConnections").replace(
        "{n}",
        number(forwards, locale),
      ),
    tunnels &&
      t(tunnels === 1 ? "dashOneTunnel" : "dashTunnels").replace(
        "{n}",
        number(tunnels, locale),
      ),
  ].filter(Boolean);
  return (
    <div className="kpi-grid">
      <LiveTrafficFigure navigate={navigate} />
      <Kpi
        icon={Layers3}
        label={t("dashServices")}
        value={
          <>
            {number(running, locale)}
            <small> / {number(services, locale)}</small>
          </>
        }
        detail={kinds.join(" · ") || t("dashNoServices")}
        tone={services && running < services ? "alert" : undefined}
        visual={tones.length > 0 && <Segments tones={tones} />}
        onClick={() => navigate("connections")}
      />
      <Kpi
        icon={HeartPulse}
        label={t("dashHealth")}
        value={monitoring ? percent(summary?.uptime_24h, locale) : "—"}
        detail={
          monitoring && summary
            ? t("dashHealthDetail")
                .replace("{up}", number(summary.up, locale))
                .replace("{all}", number(summary.owners, locale))
            : t("dashHealthOff")
        }
        tone={
          !monitoring
            ? "muted"
            : tone === "ok"
              ? "ok"
              : tone === "none"
                ? undefined
                : "alert"
        }
        visual={
          monitoring &&
          health && (
            <span className="kpi-hours" dir="ltr">
              {hourlyMean(health.owners).map((value, i) => (
                <i
                  key={i}
                  className="uptime-cell"
                  data-tone={uptimeTone(value)}
                />
              ))}
            </span>
          )
        }
        onClick={() => navigate("health")}
      />
      <Kpi
        icon={issues.length ? CircleAlert : CircleCheck}
        label={t("needsAttention")}
        value={number(issues.length, locale)}
        detail={
          issues.length ? (
            <IssueNames names={issues.map((x) => x.name)} />
          ) : (
            t("allHealthy")
          )
        }
        tone={issues.length ? "alert" : "ok"}
        visual={
          <Segments
            tones={issues.length ? issues.map((x) => x.tone) : ["ok"]}
          />
        }
        onClick={issues.length ? onIssues : undefined}
      />
    </div>
  );
}
