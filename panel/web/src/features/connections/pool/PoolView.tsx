import { useContext, useState } from "react";
import {
  Activity,
  ArrowDownLeft,
  ArrowUpRight,
  ChevronDown,
  Pause,
  RefreshCw,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { CopyButton } from "@/components/CopyButton";
import { api, type Connection } from "@/lib/api";
import { LocaleContext, useT, errorMessage } from "@/lib/i18n";
import { bitRate, number, trafficBytes } from "@/lib/format";
import { usePoll } from "@/lib/use-poll";
import { useRefresh, refreshSeconds } from "@/lib/refresh";
import { useOnDemand } from "../../operations/hooks";
import type { FlowCounts, HealthView } from "../../operations/types";
import { stamp } from "../../health/format";
import { targetStates } from "../route-line";
import { policyLabel } from "../nft-policy";
import { MaintenanceLabel } from "../MaintenanceLabel";
import { poolShares, sample, weightHint, type Session } from "./analysis";
import { RateChart } from "./RateChart";
import { Memory } from "./Memory";
import { DestinationActions } from "./DestinationActions";
import { HelpTip } from "@/components/help";
import { scanPath, type Scan } from "./scan";
import "./pool.css";

const statusLabel = {
  unknown: "healthUnknown",
  up: "healthUp",
  down: "healthDown",
  degraded: "healthDegraded",
};

export default function PoolView({
  row,
  health,
  run,
}: {
  row: Connection;
  health?: HealthView;
  run?: (req: unknown) => Promise<void>;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { choice, nonce } = useRefresh("live");
  const [playing, play] = useState(false);
  const [refresh, request] = useState(0);
  const [session, record] = useState<Session>({ history: [] });
  const [error, fail] = useState("");
  const [open, expand] = useState<string>();
  const [baseline, startCount] = useState<Record<string, number>>();
  const scan = useOnDemand<Scan>(scanPath(row, "active"));
  const seconds = refreshSeconds(choice, 10);
  const live = playing && seconds > 0;
  usePoll(
    async (signal) => {
      try {
        const data = await api<FlowCounts>(
          "health/flows?owner=" + encodeURIComponent(row.id),
          undefined,
          signal,
        );
        if (signal.aborted) return;
        if (
          !data.traffic ||
          data.owner !== row.id ||
          (data.revision && data.revision !== row.revision)
        ) {
          fail(t("poolStale"));
          return;
        }
        record((prev) => sample(prev, data));
        fail("");
      } catch (e) {
        if (!signal.aborted) fail(errorMessage(e));
      }
    },
    { seconds, manual: !live, restartOn: nonce + "-" + refresh },
  );
  const value = error ? undefined : session.current;
  const targets = row.resolved?.length ? row.resolved : row.targets;
  const excluded = health?.failover?.[row.id]?.excluded ?? [];
  const states = targetStates({ id: row.id, targets }, health);
  const rows = poolShares(targets, excluded, value, row.strategy);
  const hint = weightHint(rows, value?.total ?? 0);
  const percent = (n?: number) =>
    n == null ? "—" : number(n, locale, 1) + "%";
  const active = scan.error ? undefined : scan.value?.active;
  const outages = health?.outages?.filter((o) => o.owner === row.id) ?? [];
  const [volume, byVolume] = useState(false);
  return (
    <div className="pool">
      <div className="pool-head">
        <div className="grid gap-1">
          <h3>{t("healthFlows")}</h3>
          <p className="pool-note">{policyLabel(row, t)}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant="outline"
            onClick={() => request((n) => n + 1)}
            aria-label={t("refresh")}
          >
            <RefreshCw />
          </Button>
          <Button
            size="sm"
            variant={live ? "outline" : "default"}
            disabled={!seconds}
            aria-pressed={live}
            onClick={() => {
              play(!live);
              if (!live && !open) expand(rows[0]?.key);
            }}
          >
            {live ? <Pause /> : <Activity />}
            {live ? t("poolPause") : t("poolLive")}
          </Button>
        </div>
      </div>
      <p className="pool-note">
        {!seconds
          ? t("poolDisabled")
          : t("poolCadence").replace("{n}", String(seconds))}
      </p>
      {error && (
        <p role="alert" className="field-error">
          {error}
        </p>
      )}
      {row.sticky_seconds != null && <Memory row={row} run={run} />}
      <div className="pool-head">
        <div className="pool-range" role="group" aria-label={t("flowShare")}>
          {[false, true].map((mode) => (
            <button
              type="button"
              key={String(mode)}
              aria-pressed={volume === mode}
              onClick={() => byVolume(mode)}
            >
              {t(mode ? "flowVolume" : "flowNew")}
            </button>
          ))}
        </div>
        {value && (
          <time className="pool-note">{stamp(value.time, locale)}</time>
        )}
      </div>
      <ul className="pool-list">
        {rows.map(
          (
            { key, t: target, expected, actual, share, flows, bytes, counters },
            i,
          ) => {
            const state = states[i],
              isOpen = key === open;
            const rate =
              live && value ? session.history.at(-1)?.rates[key] : undefined;
            const checkKey = [
              row.id,
              row.protocol === "udp" ? "icmp" : "tcp",
              target.ip,
              ...(row.protocol === "udp" ? [] : [target.port]),
            ].join("|");
            const events = outages
              .filter((o) => o.key === checkKey)
              .sort((a, b) => Date.parse(b.start) - Date.parse(a.start))
              .slice(0, 5);
            const part = volume ? share : actual;
            const first = baseline?.[key],
              remaining = active?.[key];
            return (
              <li key={key} data-open={isOpen}>
                <div className="pool-head">
                  <div className="pool-address">
                    <span data-status={state.status} aria-hidden />
                    <CopyButton
                      className="h-auto min-w-0 p-0 font-mono text-xs whitespace-normal wrap-anywhere"
                      variant="ghost"
                      dir="ltr"
                      label={key}
                      text={key}
                    />
                  </div>
                  <button
                    className="pool-toggle"
                    type="button"
                    aria-expanded={isOpen}
                    aria-label={t("poolDetails") + " " + key}
                    onClick={() => expand(isOpen ? undefined : key)}
                  >
                    {t("poolDetails")}
                    <ChevronDown className="size-4" />
                  </button>
                  <DestinationActions row={row} index={i + 1} />
                </div>
                {target.return_at && (
                  <p className="pool-note">
                    {t(
                      target.return_at * 1000 >
                        Date.parse(
                          value?.time ?? scan.value?.time ?? "1970-01-01",
                        )
                        ? "paReturnAt"
                        : "paWaiting",
                    )}{" "}
                    <bdi dir="ltr">
                      {stamp(
                        new Date(target.return_at * 1000).toISOString(),
                        locale,
                      )}
                    </bdi>
                  </p>
                )}
                <div className="pool-meta">
                  {!target.maintenance && (
                    <span data-health={state.status}>
                      {t(statusLabel[state.status])}
                      {state.ms != null && (
                        <>
                          {" "}
                          ·{" "}
                          <bdi dir="ltr">{number(state.ms, locale, 1)} ms</bdi>
                        </>
                      )}
                    </span>
                  )}
                  {!target.backup && <span>{t("primaryTarget")}</span>}
                  {(target.maintenance || target.backup) && (
                    <MaintenanceLabel target={target} />
                  )}
                  {state.excluded && (
                    <span className="text-(--warning-text)">
                      {t("poolExcluded")}
                    </span>
                  )}
                  <span>
                    {t("weight")} {target.weight}
                  </span>
                  {active?.[key] != null && (
                    <span>
                      {t("poolActive")} {number(active[key], locale)}
                    </span>
                  )}
                </div>
                {target.maintenance === "drain" &&
                  first != null &&
                  remaining != null &&
                  first > 0 && (
                    <div className="grid gap-1 text-xs text-muted-foreground">
                      <span>
                        {t("paDrained")} ·{" "}
                        <bdi dir="ltr">
                          {number(remaining, locale)} / {number(first, locale)}
                        </bdi>
                      </span>
                      <progress
                        className="h-1.5 w-full accent-primary"
                        max={first}
                        value={Math.max(0, first - remaining)}
                        aria-label={t("paDrained")}
                      />
                    </div>
                  )}
                <div className="pool-values">
                  <div>
                    <span className="pool-note">
                      {t(volume ? "flowVolume" : "flowNew")}
                    </span>
                    <strong dir="ltr">
                      {volume
                        ? bytes == null
                          ? "—"
                          : trafficBytes(bytes, locale)
                        : flows == null
                          ? "—"
                          : number(flows, locale)}
                    </strong>
                  </div>
                  <div>
                    <span className="pool-note">{t("poolShare")}</span>
                    <strong dir="ltr">{percent(part)}</strong>
                  </div>
                  <div>
                    <span className="pool-note">{t("poolExpected")}</span>
                    <strong dir="ltr">{percent(expected)}</strong>
                  </div>
                </div>
                <div className="pool-track" dir="ltr" aria-hidden>
                  <div style={{ width: Math.min(100, part ?? 0) + "%" }} />
                  {!volume && <i style={{ left: expected + "%" }} />}
                </div>
                {live && !isOpen && (
                  <div className="pool-legend">
                    <span data-dir="out">
                      <ArrowUpRight />
                      {t("flowOut")}{" "}
                      <bdi dir="ltr">{bitRate(rate?.out, locale)}</bdi>
                    </span>
                    <span data-dir="back">
                      <ArrowDownLeft />
                      {t("flowBack")}{" "}
                      <bdi dir="ltr">{bitRate(rate?.back, locale)}</bdi>
                    </span>
                  </div>
                )}
                {isOpen && (
                  <div className="pool-detail">
                    {value &&
                      (live || session.history.length > 0) &&
                      target.maintenance !== "off" && (
                        <RateChart points={session.history} id={key} />
                      )}
                    <div className="pool-head">
                      {(["out", "back"] as const).map((d) => (
                        <span key={d}>
                          {t(d === "out" ? "flowOut" : "flowBack")}{" "}
                          <bdi dir="ltr">
                            {counters?.[d] == null
                              ? "—"
                              : trafficBytes(counters[d], locale)}
                          </bdi>
                        </span>
                      ))}
                    </div>
                    <strong>{t("poolEvents")}</strong>
                    {events.length ? (
                      events.map((o) => (
                        <div className="pool-head" key={o.id}>
                          <span>
                            {t("healthDown")} · {stamp(o.start, locale)}
                          </span>
                          <span>
                            {o.end
                              ? t("healthUp") + " · " + stamp(o.end, locale)
                              : t("poolOngoing")}
                          </span>
                        </div>
                      ))
                    ) : (
                      <p className="pool-note">{t("poolNoEvents")}</p>
                    )}
                  </div>
                )}
              </li>
            );
          },
        )}
      </ul>
      <p className="pool-note">{t("poolScope")}</p>
      {hint && (
        <aside className="pool-memory">
          <strong>
            {t("poolAdvice")} · <bdi dir="ltr">{hint.key}</bdi>
          </strong>
          {rows.some(
            (r) =>
              r.key === hint.key &&
              r.actual != null &&
              Math.abs(r.actual - r.expected) <= 5,
          ) && <p>{t("paSkew")}</p>}
          {hint.weight
            ? t("poolLower").replace("{n}", String(hint.weight))
            : t("poolRaise")}
        </aside>
      )}
      <div className="pool-head">
        <Button
          size="sm"
          variant="outline"
          disabled={scan.busy}
          onClick={() => {
            if (!baseline && active) startCount(active);
            void scan.load();
          }}
        >
          {t("poolScan")}
        </Button>
        <HelpTip>{t("poolScanHelp")}</HelpTip>
        {active && (
          <time className="pool-note">{stamp(scan.value?.time, locale)}</time>
        )}
      </div>

      {scan.error && (
        <p role="alert" className="field-error">
          {scan.error}
        </p>
      )}
      {!scan.error && scan.value && scan.value.status !== "ok" && (
        <p role="status" className="text-(--warning-text)">
          {t(
            scan.value.status === "missing"
              ? "poolMissing"
              : "portScan_" + scan.value.status,
          )}
        </p>
      )}
    </div>
  );
}
