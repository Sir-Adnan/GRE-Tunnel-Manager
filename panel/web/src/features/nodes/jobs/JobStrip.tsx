import { useState } from "react";
import { Cable, LoaderCircle, TriangleAlert } from "lucide-react";
import { api } from "@/lib/api";
import { errorMessage, useT } from "@/lib/i18n";
import { engineName } from "@/lib/format";
import { Button } from "@/components/ui/button";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { ENGINE_ICONS } from "@/features/reverse/icons";
import {
  jobCode,
  jobFailed,
  jobProgress,
  jobState,
  jobWork,
  type PairJob,
} from "./pair-jobs";

/**
 * Tunnels being made on two servers, and those that failed lately: the route,
 * the current step and the way out. Nothing shows when there are none.
 */
export function JobStrip({
  jobs,
  nameOf,
  onChanged,
}: {
  jobs: PairJob[];
  nameOf: (node: string) => string;
  onChanged: () => Promise<void>;
}) {
  const t = useT();
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  if (!jobs.length) return null;
  async function decide(job: PairJob, decision: "confirm" | "rollback") {
    setBusy(job.id);
    setError("");
    try {
      await api("nodes/pairs/decision", {
        id: job.id,
        revision: job.revision,
        decision,
      });
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      await onChanged();
      setBusy("");
    }
  }
  return (
    <section className="job-strip" aria-label={t("jobsTitle")}>
      {error && (
        <Alert variant="destructive" role="alert">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      <ul>
        {jobs.map((job) => {
          const failed = jobFailed(job);
          const code = failed ? jobCode(job) : undefined;
          const { work, engine = "" } = jobWork(job);
          return (
            <li
              key={job.id}
              className="job"
              data-tone={failed ? "failed" : "active"}
            >
              <span className="job-icon" aria-hidden>
                {failed ? (
                  <TriangleAlert />
                ) : job.state === "queued" ? (
                  (ENGINE_ICONS[engine as keyof typeof ENGINE_ICONS] ?? (
                    <Cable />
                  ))
                ) : (
                  <LoaderCircle className="animate-spin" />
                )}
              </span>
              <div className="job-text">
                <p className="job-title">
                  <bdi>{job.name}</bdi>
                  <span>
                    {t(work)}
                    {engine && (
                      <>
                        {" · "}
                        <bdi>{engineName(engine)}</bdi>
                      </>
                    )}
                  </span>
                </p>
                <p className="job-route">
                  <bdi>{nameOf(job.steps[0]?.node)}</bdi>
                  {" ⇄ "}
                  <bdi>{nameOf(job.steps[1]?.node)}</bdi>
                </p>
                {code && (
                  <p className="job-why">
                    {job.reason_node && (
                      <>
                        <bdi>{nameOf(job.reason_node)}</bdi>:{" "}
                      </>
                    )}
                    {t(`pairCode_${code}`)}
                  </p>
                )}
              </div>
              <span className="job-state" role="status">
                {t(jobState(job))}
              </span>
              {(!failed || job.state === "needs_attention") && (
                <div className="job-actions">
                  {job.state === "awaiting_confirmation" && (
                    <Button
                      size="sm"
                      disabled={!!busy}
                      onClick={() => void decide(job, "confirm")}
                    >
                      {t("pairConfirm")}
                    </Button>
                  )}
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={!!busy || job.state === "rolling_back"}
                    onClick={() => void decide(job, "rollback")}
                  >
                    {t(failed ? "pairRetryRecovery" : "cancel")}
                  </Button>
                </div>
              )}
              {!failed && (
                <span className="job-bar" aria-hidden>
                  <i style={{ transform: `scaleX(${jobProgress(job)})` }} />
                </span>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
