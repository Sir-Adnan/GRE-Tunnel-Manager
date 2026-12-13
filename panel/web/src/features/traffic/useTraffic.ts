import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { usePoll } from "@/lib/use-poll";
import { refreshSeconds, useRefresh } from "@/lib/refresh";
import type { Metrics, Inventory } from "@/lib/api";
import { errorMessage } from "@/lib/i18n";

/** Owns drafts, API results and persisted accounting independently of presentation. */
export function useTraffic(
  run: (request: unknown) => Promise<void>,
  inventory: Inventory,
) {
  const [metrics, setMetrics] = useState<Metrics>();
  const [enabled, setEnabled] = useState(false);
  const [interval, setSampleInterval] = useState(60);
  const [retention, setRetention] = useState(0);
  const [price, setPrice] = useState("");
  const [currency, setCurrency] = useState("");
  const [ids, setIDs] = useState<string[]>([]);
  const [all, setAll] = useState(true);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(false);
  const { choice: usageChoice } = useRefresh("usage");
  /** The server counts usage this often; a page refresh is never faster. */
  const collectEvery = Math.max(30, metrics?.settings.interval ?? 0);
  function accept(value: Metrics, syncDraft = false) {
    setMetrics(value);
    if (syncDraft) {
      setEnabled(value.settings.enabled);
      setSampleInterval(value.settings.interval);
      setRetention(value.settings.retention_hours || 0);
      setPrice(value.settings.price ? String(value.settings.price) : "");
      setCurrency(value.settings.currency || "");
      setIDs(value.settings.ids || []);
      setAll(!value.settings.ids?.length);
    }
  }
  useEffect(() => {
    let live = true;
    api<Metrics>("metrics")
      .then((value) => {
        if (live) accept(value, true);
      })
      .catch((error) => live && setError(errorMessage(error)));
    return () => {
      live = false;
    };
  }, []);
  usePoll(
    async (signal) => {
      try {
        const value = await api<Metrics>("metrics", undefined, signal);
        if (!signal.aborted) accept(value);
      } catch (e) {
        if (!signal.aborted) setError(errorMessage(e));
      }
    },
    {
      seconds: refreshSeconds(usageChoice, collectEvery),
      // The first load runs above and Refresh now calls refresh(); off keeps what is shown.
      enabled: Boolean(metrics?.settings.enabled) && usageChoice !== "off",
      immediate: false,
    },
  );
  const requestedIDs = all ? [] : ids;
  const dirty = Boolean(
    metrics &&
    (enabled !== metrics.settings.enabled ||
      interval !== metrics.settings.interval ||
      retention !== (metrics.settings.retention_hours || 0) ||
      Number(price) !== (metrics.settings.price || 0) ||
      currency.trim() !== (metrics.settings.currency || "") ||
      [...requestedIDs].sort().join() !==
        [...(metrics.settings.ids || [])].sort().join()),
  );
  const available = new Set([
    ...inventory.connections.map((c) => c.id),
    ...inventory.resources.map((r) => r.id),
  ]);
  const protectionConflict = Object.entries(metrics?.policies || {}).some(
    ([id, p]) =>
      p.stop_on_limit &&
      available.has(id) &&
      (!enabled || (!all && !ids.includes(id))),
  );
  const invalid =
    protectionConflict ||
    !Number.isInteger(interval) ||
    interval < 15 ||
    interval > 3600 ||
    !(Number(price) >= 0) ||
    (enabled && !all && !ids.length);
  /** Puts the saved settings back in the form. */
  const discard = () => metrics && accept(metrics, true);
  async function refresh() {
    setLoading(true);
    setError("");
    try {
      accept(await api<Metrics>("metrics"), !metrics);
    } catch (error) {
      setError(errorMessage(error));
    } finally {
      setLoading(false);
    }
  }
  async function save(event: React.FormEvent) {
    event.preventDefault();
    if (!metrics || invalid) return;
    setBusy(true);
    setError("");
    try {
      await run({
        action: "metrics-configure",
        metrics_revision: metrics.revision,
        metrics: {
          enabled,
          interval,
          ids: requestedIDs,
          retention_hours: retention,
          price: Number(price) || 0,
          currency: currency.trim(),
        },
      });
      accept(await api<Metrics>("metrics"), true);
    } catch (error) {
      setError(errorMessage(error));
    } finally {
      setBusy(false);
    }
  }
  async function configure(change: Partial<Metrics["settings"]>) {
    if (!metrics) return;
    setBusy(true);
    setError("");
    try {
      await run({
        action: "metrics-configure",
        metrics_revision: metrics.revision,
        metrics: {
          ...metrics.settings,
          interval: metrics.settings.interval || 60,
          retention_hours: Math.max(metrics.settings.retention_hours || 0, 720),
          ...change,
        },
      });
      accept(await api<Metrics>("metrics"), true);
    } catch (error) {
      setError(errorMessage(error));
    } finally {
      setBusy(false);
    }
  }
  /** One-tap start: every supported connection, with a month of history. */
  const enableAll = () => configure({ enabled: true, ids: [] });
  /** One-tap history for a collection that runs without it. */
  const keepRecord = () => configure({});
  return {
    enableAll,
    metrics,
    enabled,
    setEnabled,
    interval,
    setSampleInterval,
    retention,
    setRetention,
    price,
    setPrice,
    currency,
    setCurrency,
    keepRecord,
    ids,
    setIDs,
    all,
    setAll,
    error,
    busy,
    loading,
    dirty,
    invalid,
    protectionConflict,
    collectEvery,
    refresh,
    save,
    discard,
  };
}
