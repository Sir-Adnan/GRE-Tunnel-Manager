// Live per-connection throughput. One poll per page (the provider), at the
// shared live pace while the page is visible; the server reads the counters usage
// collection already keeps, so nothing runs when no one is looking. Trends
// live in memory only and survive a quick change of page.
import { createContext, useContext, useEffect, useMemo, useState } from "react";
import { api, type TrafficLive } from "@/lib/api";
import { minuteSamples, pushSample } from "@/lib/sparkline";
import { usePoll } from "@/lib/use-poll";
import { refreshSeconds, useRefresh } from "@/lib/refresh";

export type LiveRate = { received: number; sent: number };
/** Recent readings of both directions, newest last. */
export type LiveHistory = {
  received: readonly number[];
  sent: readonly number[];
};
export type LiveTraffic = {
  /** Usage collection is on, so rates can exist. Undefined until the first answer. */
  enabled?: boolean;
  /** A second sample has arrived, so rates are real. */
  ready: boolean;
  error: boolean;
  rates: Record<string, LiveRate>;
  /** Combined rate of every collected connection, newest last. */
  total: LiveHistory;
  /** The last minute per connection, for its chart. */
  history: Record<string, LiveHistory>;
  /** Received + sent per connection, newest last. */
  trends: Record<string, readonly number[]>;
};

const idle: LiveTraffic = {
  ready: false,
  error: false,
  rates: {},
  total: { received: [], sent: [] },
  history: {},
  trends: {},
};

// The minute on screen stays when the person moves between the dashboard,
// Connections and Traffic; after a longer pause it would show a gap as if it
// were steady, so it starts over.
const keepFor = 15_000;
let last: { at: number; state: LiveTraffic } | undefined;
const recent = () =>
  last && Date.now() - last.at < keepFor ? last.state : idle;

const none: ReadonlySet<string> = new Set();

export const LiveContext = createContext<LiveTraffic>(idle);

/** `uncounted`: ids left out of the total (GRE interfaces carry the same bytes as the forwards over them). */
function accept(
  current: LiveTraffic,
  sample: TrafficLive,
  uncounted: ReadonlySet<string>,
  keep: number,
): LiveTraffic {
  if (!sample.enabled) return { ...idle, enabled: false };
  const rates: Record<string, LiveRate> = {};
  let received = 0,
    sent = 0;
  for (const [id, r] of Object.entries(sample.rates)) {
    rates[id] = { received: r.received_per_second, sent: r.sent_per_second };
    if (uncounted.has(id)) continue;
    received += r.received_per_second;
    sent += r.sent_per_second;
  }
  const ready = sample.window_seconds > 0;
  if (!ready) return { ...current, enabled: true, ready, error: false, rates };
  const history: Record<string, LiveHistory> = {};
  const trends: Record<string, readonly number[]> = {};
  for (const [id, r] of Object.entries(rates)) {
    const before = current.history[id];
    const received = pushSample(before?.received ?? [], r.received, keep);
    const sent = pushSample(before?.sent ?? [], r.sent, keep);
    history[id] = { received, sent };
    trends[id] = received.map((value, i) => value + sent[i]);
  }
  return {
    enabled: true,
    ready,
    error: Boolean(sample.error),
    rates,
    history,
    trends,
    total: {
      received: pushSample(current.total.received, received, keep),
      sent: pushSample(current.total.sent, sent, keep),
    },
  };
}

/** Polls metrics/live at the shared live pace (lib/refresh); slows to 30 s while usage collection is off. */
export function useLiveTraffic(
  enabled = true,
  uncounted: ReadonlySet<string> = none,
): LiveTraffic {
  const [state, setState] = useState<LiveTraffic>(recent);
  useEffect(() => {
    if (state.ready) last = { at: Date.now(), state };
  }, [state]);
  const { choice, nonce } = useRefresh("live");
  const paused = choice === "off";
  const keep = minuteSamples(refreshSeconds(choice));
  usePoll(
    async (signal) => {
      try {
        const sample = await api<TrafficLive>(
          "metrics/live",
          undefined,
          signal,
        );
        if (!signal.aborted)
          setState((s) => accept(s, sample, uncounted, keep));
      } catch {
        if (!signal.aborted && !document.hidden)
          setState((s) => ({ ...s, error: true }));
      }
    },
    {
      seconds: state.enabled === false ? 30 : refreshSeconds(choice),
      // Off freezes the rates; Refresh now still takes one sample.
      enabled: enabled && (!paused || nonce > 0),
      manual: paused,
      restartOn: nonce,
    },
  );
  return state;
}

export const useLive = () => useContext(LiveContext);

/** A rate over the last ten seconds or so, for ranking. */
const steady = (trend: readonly number[]) => {
  const recent = trend.slice(-8);
  return recent.reduce((a, b) => a + b, 0) / Math.max(1, recent.length);
};

/**
 * The busiest connections right now. They rank by their last few samples, so
 * two that are close do not swap places with every reading.
 */
export function useBusiest(limit: number) {
  const { rates, trends } = useLive();
  return useMemo(
    () =>
      Object.entries(rates)
        .map(([id, r]) => ({ id, ...r, total: r.received + r.sent }))
        .filter((r) => r.total > 0)
        .sort((a, b) => steady(trends[b.id] ?? []) - steady(trends[a.id] ?? []))
        .slice(0, limit),
    [rates, trends, limit],
  );
}
