import { useContext } from "react";
import { Radar } from "lucide-react";
import { LocaleContext, useT } from "@/lib/i18n";
import { number, trafficBytes } from "@/lib/format";
import { milliseconds, stamp } from "@/features/health/format";
import { Meter } from "@/features/health/Indicators";
import { SpeedRun } from "./SpeedRun";
import type { Node } from "./types";

/** Host pressure the Node reported with its probes. */
export function NodePressure({ node }: { node: Node }) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const host = node.probes?.report.host;
  if (!host) return null;
  const memory = host.memory_total
    ? (100 * (host.memory_total - host.memory_available)) / host.memory_total
    : undefined;
  const flows =
    host.conntrack_count != null && host.conntrack_max
      ? (100 * host.conntrack_count) / host.conntrack_max
      : undefined;
  const rows = [
    [
      "nodeCpu",
      host.cpu_percent,
      host.cpu_percent == null ? "—" : `${number(host.cpu_percent, locale)}%`,
    ],
    [
      "nodeMemory",
      memory,
      host.memory_total
        ? `${trafficBytes(host.memory_total - host.memory_available, locale)} / ${trafficBytes(host.memory_total, locale)}`
        : "—",
    ],
    [
      "nodeFlows",
      flows,
      host.conntrack_count == null
        ? "—"
        : `${number(host.conntrack_count, locale)} / ${number(host.conntrack_max ?? 0, locale)}`,
    ],
  ] as const;
  return (
    <dl className="node-pressure">
      {rows.map(([label, value, text]) => (
        <div key={label}>
          <dt>{t(label)}</dt>
          <dd>
            <bdi dir="ltr">{text}</bdi>
          </dd>
          <Meter value={value} label={t(label)} />
        </div>
      ))}
    </dl>
  );
}

/** GRE tunnels checked from the Node's side, with an on-demand speed test. */
export function FarSide({ node }: { node: Node }) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const report = node.probes?.report;
  if (!report)
    return <p className="text-sm text-muted-foreground">{t("farSideNone")}</p>;
  return (
    <div className="flex min-w-0 flex-col gap-4">
      <p className="text-sm text-muted-foreground">
        {t("farSideIntro")}{" "}
        <span className="whitespace-nowrap">
          {t("farSideAt").replace("{t}", stamp(node.probes?.seen, locale))}
        </span>
      </p>
      <NodePressure node={node} />
      {report.tunnels.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("farSideNoTunnels")}</p>
      ) : (
        <ul className="far-list">
          {report.tunnels.map((tunnel) => (
            <li key={tunnel.id} className="far-row" data-ok={tunnel.ok}>
              <Radar
                className="size-4 shrink-0 text-muted-foreground"
                aria-hidden
              />
              <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                <span className="flex flex-wrap items-center gap-2">
                  <code dir="ltr" className="text-xs font-medium">
                    {tunnel.id}
                  </code>
                  <span
                    className="status-pill"
                    data-status={tunnel.ok ? "up" : "down"}
                  >
                    <span className="status-pill-dot" aria-hidden />
                    {tunnel.ok ? t("farSideAnswers") : t("farSideSilent")}
                  </span>
                  {!tunnel.up && (
                    <span className="text-xs text-destructive">
                      {t("farSideIfaceDown")}
                    </span>
                  )}
                </span>
                <span className="text-xs text-muted-foreground">
                  <bdi dir="ltr">
                    {tunnel.address} → {tunnel.peer} · {tunnel.local} ⇄{" "}
                    {tunnel.remote}
                  </bdi>
                  {tunnel.rtt_ms != null && (
                    <>
                      {" "}
                      ·{" "}
                      <bdi dir="ltr">{milliseconds(tunnel.rtt_ms, locale)}</bdi>
                    </>
                  )}
                </span>
              </div>
              {!node.local && <SpeedRun node={node} tunnel={tunnel} />}
            </li>
          ))}
        </ul>
      )}
      <p className="text-xs text-muted-foreground">{t("speedHelp")}</p>
    </div>
  );
}
