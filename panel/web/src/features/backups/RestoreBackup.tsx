import { useCallback, useEffect, useState } from "react";
import { api, operate, type Inventory } from "@/lib/api";
import { errorMessage, useT } from "@/lib/i18n";
import { usePanelRoute } from "@/lib/use-panel-route";
import { Skeleton } from "@/components/ui/skeleton";
import { RestoreProgress } from "./RestoreProgress";
import { RestoreReview } from "./RestoreReview";
import { RestoreSource, type RestoreSourceValue } from "./RestoreSource";
import { restoreTally } from "./contract";
import type { BackupReview, RestoreRun } from "./contract";

const emptyRun: RestoreRun = {
  started: "",
  host: "",
  activate: true,
  steps: [],
};

/**
 * Restore in three steps: open a backup, review it against this server, then
 * watch it come up stage by stage. The stages run on the server, so opening
 * the page again during or after a restore shows where it is.
 */
export function RestoreBackup({
  inventory,
  refreshed,
  snapshot,
}: {
  inventory: Inventory;
  refreshed: () => Promise<void>;
  /** The on-server snapshot to start from, if one was picked. */
  snapshot: string;
}) {
  const t = useT();
  const { navigate } = usePanelRoute();
  const [opened, setOpened] = useState<{
    source: RestoreSourceValue;
    review: BackupReview;
  }>();
  const [run, setRun] = useState<RestoreRun>();
  const [ready, setReady] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [warning, setWarning] = useState("");

  const load = useCallback(
    () => api<RestoreRun>("backups/progress").catch(() => undefined),
    [],
  );
  // A restore that is running, failed in part or still off is worth showing
  // when the page opens; a finished one is history.
  useEffect(() => {
    void load().then((next) => {
      const tally = next && restoreTally(next);
      if (tally && (tally.running || tally.failed || tally.paused))
        setRun(next);
      setReady(true);
    });
  }, [load]);
  const live = busy || Boolean(run && restoreTally(run).running);
  useEffect(() => {
    if (!live) return;
    const timer = window.setInterval(() => {
      void load().then((next) => {
        if (next?.steps.length) setRun(next);
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [live, load]);

  async function start(
    request: unknown,
    path: "operations" | "backups/restore",
  ) {
    setBusy(true);
    setError("");
    setWarning("");
    // The previous run must not flash while the new one is being created.
    if (path === "backups/restore") setRun(undefined);
    try {
      const job = await operate(request, undefined, path);
      const result = job.result as { warning?: string } | undefined;
      setWarning(result?.warning ?? "");
      // The file and its password leave memory with the review.
      setOpened(undefined);
      const next = await load();
      setRun(next?.steps.length ? next : undefined);
    } catch (e) {
      // A refused restore changed nothing: the review stays open.
      if (path === "backups/restore") setRun(undefined);
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
    await refreshed().catch(() => setWarning("savedRefreshFailed"));
  }

  if (!ready) return <Skeleton className="h-64 w-full" />;
  if (run || busy)
    return (
      <RestoreProgress
        run={run ?? emptyRun}
        busy={busy}
        warning={warning}
        error={error}
        onActivate={() =>
          void start({ action: "backup-activate" }, "operations")
        }
        onDone={() => {
          setRun(undefined);
          setError("");
          setWarning("");
        }}
        onOpen={navigate}
      />
    );
  if (!opened)
    return (
      <RestoreSource
        key={snapshot}
        initial={snapshot}
        onOpened={(source, review) => {
          setOpened({ source, review });
          setError("");
        }}
      />
    );
  return (
    <div className="flex flex-col gap-4">
      {error && (
        <p role="alert" className="text-body text-destructive-text">
          {t("restoreRefused")} {error}
        </p>
      )}
      <RestoreReview
        source={opened.source}
        opened={opened.review}
        inventory={inventory}
        onStart={(input) => void start(input, "backups/restore")}
        onBack={() => {
          setOpened(undefined);
          setError("");
        }}
      />
    </div>
  );
}
