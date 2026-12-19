import { lazy, Suspense, useState } from "react";
import { ArrowLeft, ArrowLeftRight, Server, Zap } from "lucide-react";
import { toast } from "sonner";
import { useT } from "@/lib/i18n";
import { usePanelRoute } from "@/lib/use-panel-route";
import { Button } from "@/components/ui/button";
import { HelpTip } from "@/components/help";
import { JobStrip } from "@/features/nodes/jobs/JobStrip";
import { jobsInSight } from "@/features/nodes/jobs/pair-jobs";
import { usePairJobs } from "@/features/nodes/jobs/use-pair-jobs";
import { pairReadiness, readinessHint } from "@/features/nodes/readiness";
import { useNodes } from "@/features/nodes/use-nodes";
import {
  REVERSE_ENGINE_ORDER,
  isReverseEngine,
} from "@/features/reverse/engines";

const ConnectDialog = lazy(() =>
  import("@/features/nodes/connect/ConnectDialog").then((m) => ({
    default: m.ConnectDialog,
  })),
);

/**
 * Both pages use Servers' job lifecycle. Only the chosen family is offered.
 */
export function QuickConnect({
  kind,
  onManual,
  onChanged,
}: {
  kind: "gre" | "reverse";
  onManual: () => void;
  /** Tunnels were made or undone; the page's list is out of date. */
  onChanged: () => void;
}) {
  const t = useT();
  const { navigate } = usePanelRoute();
  const { list, refresh } = useNodes();
  const enabled = !!list?.enabled;
  const {
    jobs,
    at,
    error,
    refresh: readJobs,
  } = usePairJobs(enabled, onChanged);
  const [open, setOpen] = useState(false);
  const nodes = list?.nodes ?? [];
  const status = pairReadiness(list);
  const gre = kind === "gre";
  const ready = status === "ready";
  const shown = jobsInSight(
    jobs.filter((j) => (gre ? j.kind === "gre" : isReverseEngine(j.kind))),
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
            {gre ? <ArrowLeftRight /> : <ArrowLeft />}
          </span>
          <span className="quick-end" data-far>
            <Server />
          </span>
        </div>
        <div className="quick-text">
          <div className="flex items-center gap-1">
            <h2 id="quick-connect-title">{t("quickConnect")}</h2>
            <HelpTip label={t("quickChoice")}>
              {t(gre ? "quickGreChoice" : "quickReverseChoice")}
            </HelpTip>
          </div>
          <p>
            {t(
              ready
                ? gre
                  ? "quickGreHelp"
                  : "quickConnectHelp"
                : readinessHint[status],
            )}
          </p>
        </div>
        <div className="quick-actions">
          {ready || status === "loading" ? (
            <Button disabled={!ready} onClick={() => setOpen(true)}>
              <Zap data-icon="inline-start" />
              {t("quickConnectStart")}
            </Button>
          ) : (
            <Button onClick={() => navigate("nodes")}>
              <Server data-icon="inline-start" />
              {t("nodes")}
            </Button>
          )}
          <Button variant="outline" onClick={onManual}>
            {t("quickConnectManual")}
          </Button>
        </div>
      </section>
      {error && (
        <p role="alert" className="field-error">
          {error}
        </p>
      )}
      <JobStrip
        jobs={shown}
        nameOf={(id) => nodes.find((n) => n.id === id)?.name ?? id}
        onChanged={readJobs}
      />
      {open && (
        <Suspense fallback={<p role="status">{t("loading")}</p>}>
          <ConnectDialog
            nodes={nodes}
            kinds={gre ? ["gre"] : REVERSE_ENGINE_ORDER}
            onStarted={(count) => {
              setOpen(false);
              toast.success(t("connectStarted").replace("{n}", String(count)));
              void readJobs();
              void refresh();
              onChanged();
            }}
            onClose={() => setOpen(false)}
          />
        </Suspense>
      )}
    </>
  );
}
