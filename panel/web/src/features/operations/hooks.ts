import { useCallback, useEffect, useState } from "react";
import { api } from "@/lib/api";
import { usePoll } from "@/lib/use-poll";
import { refreshSeconds, useRefresh } from "@/lib/refresh";
import type {
  HealthReport,
  HealthView,
  MaintenanceView,
} from "@/features/operations/types";
import type { OptimizeProfile, OptimizeView } from "@/features/optimize/types";
import { errorMessage } from "@/lib/i18n";

type Loaded<T> = {
  value?: T;
  error: string;
  reload: () => Promise<T | undefined>;
};

/**
 * Loads one read endpoint once and then polls it while the page is visible.
 * `seconds` may depend on the loaded value (pass 0 to stop polling); an
 * empty path loads nothing.
 */
export function useLoaded<T>(
  path: string,
  seconds: (value?: T) => number,
  /** manual: load on start and on each restart only; restartOn: e.g. a Refresh now counter. */
  options: { manual?: boolean; restartOn?: unknown } = {},
): Loaded<T> {
  const [value, setValue] = useState<T>();
  const [error, setError] = useState("");
  const reload = useCallback(
    async (signal?: AbortSignal) => {
      // An empty path loads nothing (an optional source that is not needed).
      if (!path) return undefined;
      try {
        const next = await api<T>(path, undefined, signal);
        if (!signal?.aborted) {
          setValue(next);
          setError("");
        }
        return next;
      } catch (e) {
        if (!signal?.aborted) setError(errorMessage(e));
        return undefined;
      }
    },
    [path],
  );
  // Runs at once and whenever the page becomes visible; slow refresh while idle.
  // A new path (another optimization profile) loads at once.
  usePoll(reload, {
    seconds: seconds(value) || 600,
    restartOn: `${path}#${String(options.restartOn ?? "")}`,
    manual: options.manual,
  });
  // Stable, so callers may list it in effect dependencies.
  const reloadNow = useCallback(() => reload(), [reload]);
  return { value, error, reload: reloadNow };
}

/** The monitor's own cadence in seconds (at least 10), or 0 while it is off. */
export function healthCadence(view?: HealthView): number {
  return view?.settings.enabled ? Math.max(10, view.settings.interval) : 0;
}

/**
 * Polls at the shared health pace (lib/refresh): Auto follows the monitor,
 * every 10 minutes while the monitor is off; Off loads on open and on Refresh now.
 */
export function useHealthView() {
  const { choice, nonce } = useRefresh("health");
  return useLoaded<HealthView>(
    "health",
    (v) => refreshSeconds(choice, healthCadence(v)),
    { manual: choice === "off", restartOn: nonce },
  );
}

/** Fast while a run is pending (for the countdown), otherwise every 30 s. */
export function useMaintenanceView() {
  return useLoaded<MaintenanceView>("maintenance", (v) =>
    v?.plans.some((p) => p.state.pending) ? 5 : 30,
  );
}

export function useHealthReport(week: number, weekStart: number) {
  const [value, setValue] = useState<HealthReport>();
  const [error, setError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    api<HealthReport>(
      `health/report?week=${week}&week_start=${weekStart}`,
      undefined,
      controller.signal,
    )
      .then((next) => {
        setValue(next);
        setError("");
      })
      .catch((e) => {
        if (!controller.signal.aborted) setError(errorMessage(e));
      });
    return () => controller.abort();
  }, [week, weekStart]);
  return { value, error };
}

/** Re-renders every second while mounted, for countdowns. */
export function useNow(active: boolean) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [active]);
  return now;
}

/** Optimization state; polled slowly, reloaded after every change. */
export function useOptimizeView(profile?: OptimizeProfile) {
  return useLoaded<OptimizeView>(
    profile
      ? `optimize?level=${profile.level}&goal=${profile.goal}`
      : "optimize",
    () => 60,
  );
}

/**
 * One on-demand read (flow counts, MTU test): `load` starts it, `value`
 * keeps the last answer until the next call.
 */
export function useOnDemand<T>(path: string) {
  const [value, setValue] = useState<T>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    setBusy(true);
    setError("");
    try {
      setValue(await api<T>(path));
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }, [path]);
  return { value, error, busy, load };
}
