import { useState } from "react";
import { ArrowLeft, Plus, Server, Zap } from "lucide-react";
import { toast } from "sonner";
import { useT } from "@/lib/i18n";
import { usePanelRoute } from "@/lib/use-panel-route";
import { Button } from "@/components/ui/button";
import { ConnectDialog } from "@/features/nodes/connect/ConnectDialog";
import { JobStrip } from "@/features/nodes/jobs/JobStrip";
import { jobsInSight } from "@/features/nodes/jobs/pair-jobs";
import { usePairJobs } from "@/features/nodes/jobs/use-pair-jobs";
import { operable } from "@/features/nodes/hub-model";
import { useNodes } from "@/features/nodes/use-nodes";
import { REVERSE_ENGINE_ORDER, isReverseEngine } from "./engines";

/**
 * The quick way to a reverse tunnel: both ends at once from this panel. With
 * no other server joined yet it says what is missing and offers the two ways
 * on: join one, or set up this end by hand.
 */
export function QuickConnect({
  onManual,
  onChanged,
}: {
  onManual: () => void;
  /** Tunnels were made or undone; the page's list is out of date. */
  onChanged: () => void;
}) {
  const t = useT();
  const { navigate } = usePanelRoute();
  const { list, refresh } = useNodes();
  const enabled = !!list?.enabled;
  const { jobs, at, refresh: readJobs } = usePairJobs(enabled, onChanged);
  const [open, setOpen] = useState(false);
  const nodes = list?.nodes ?? [];
  const ready = enabled && nodes.filter(operable).length >= 2;
  const shown = jobsInSight(
    jobs.filter((j) => isReverseEngine(j.kind)),
    at,
  );
  return (
    <>
      <section className="quick-connect" aria-labelledby="quick-connect-title">
        <div className="quick-route" aria-hidden>
          <span className="quick-end">
            <Server />
          </span>
          <span className="quick-wire">
            <ArrowLeft />
          </span>
          <span className="quick-end" data-far>
            <Server />
          </span>
        </div>
        <div className="quick-text">
          <h2 id="quick-connect-title">{t("quickConnect")}</h2>
          <p>
            {t(
              ready || list === undefined
                ? "quickConnectHelp"
                : "quickConnectNoServer",
            )}
          </p>
        </div>
        <div className="quick-actions">
          {ready || list === undefined ? (
            <Button disabled={!ready} onClick={() => setOpen(true)}>
              <Zap data-icon="inline-start" />
              {t("quickConnectStart")}
            </Button>
          ) : (
            <Button onClick={() => navigate("nodes")}>
              <Plus data-icon="inline-start" />
              {t("quickConnectAdd")}
            </Button>
          )}
          <Button variant="outline" onClick={onManual}>
            {t("quickConnectManual")}
          </Button>
        </div>
      </section>
      <JobStrip
        jobs={shown}
        nameOf={(id) => nodes.find((n) => n.id === id)?.name ?? id}
        onChanged={readJobs}
      />
      {open && (
        <ConnectDialog
          nodes={nodes}
          kinds={REVERSE_ENGINE_ORDER}
          onStarted={(count) => {
            setOpen(false);
            toast.success(t("connectStarted").replace("{n}", String(count)));
            void readJobs();
            void refresh();
          }}
          onClose={() => setOpen(false)}
        />
      )}
    </>
  );
}
