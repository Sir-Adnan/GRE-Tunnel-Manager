import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "@/lib/api";
import { errorMessage } from "@/lib/i18n";
import { usePoll } from "@/lib/use-poll";
import { jobFinished, type PairJob } from "./pair-jobs";

/**
 * The hub's paired jobs, read every two seconds while one is under way. When
 * the last one ends, `onSettled` runs and pages showing servers reload.
 */
export function usePairJobs(enabled: boolean, onSettled?: () => void) {
  // The time of the last read dates failed jobs without a clock in render.
  const [{ jobs, at }, setJobs] = useState<{ jobs: PairJob[]; at: number }>({
    jobs: [],
    at: 0,
  });
  const [error, setError] = useState("");
  const refresh = useCallback(async () => {
    if (!enabled) return;
    try {
      const list = await api<PairJob[]>("nodes/pairs");
      setJobs({ jobs: list, at: Date.now() });
      setError("");
    } catch (e) {
      setError(errorMessage(e));
    }
  }, [enabled]);
  const active = jobs.some((j) => !jobFinished(j));
  useEffect(() => {
    const reload = () => void refresh();
    reload();
    window.addEventListener("gtm:nodes-refresh", reload);
    return () => window.removeEventListener("gtm:nodes-refresh", reload);
  }, [refresh]);
  usePoll(refresh, { seconds: 2, enabled: enabled && active });
  const settled = useRef(onSettled);
  useEffect(() => {
    settled.current = onSettled;
  });
  const wasActive = useRef(false);
  useEffect(() => {
    if (wasActive.current && !active) {
      window.dispatchEvent(new Event("gtm:nodes-refresh"));
      settled.current?.();
    }
    wasActive.current = active;
  }, [active]);
  return { jobs, at, active, error, refresh };
}
