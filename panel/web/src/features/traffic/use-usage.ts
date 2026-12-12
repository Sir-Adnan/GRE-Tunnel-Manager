// One chart period from the server. A change of period keeps the old columns
// on screen until the new ones arrive, so the card never collapses.
import { useState } from "react";
import { api, type UsageView } from "@/lib/api";
import { errorMessage } from "@/lib/i18n";
import { usePoll } from "@/lib/use-poll";
import type { UsageRange } from "./usage-chart";

export function useUsage(
  range: UsageRange,
  {
    enabled,
    seconds,
    version,
  }: { enabled: boolean; seconds: number; version: string },
) {
  const [view, setView] = useState<UsageView>();
  const [error, setError] = useState("");
  usePoll(
    async (signal) => {
      try {
        const zone = -new Date().getTimezoneOffset();
        const next = await api<UsageView>(
          `metrics/usage?range=${range}&zone=${zone}`,
          undefined,
          signal,
        );
        if (signal.aborted) return;
        setView(next);
        setError("");
      } catch (e) {
        if (!signal.aborted) setError(errorMessage(e));
      }
    },
    {
      seconds: Math.max(60, seconds),
      enabled,
      restartOn: `${range} ${version}`,
    },
  );
  return { view, error, pending: enabled && !error && view?.range !== range };
}
