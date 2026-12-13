// What was done on two servers at once, newest first: each job with the state
// of both servers. The panel keeps the last 32; running ones are cancelled in
// the strip above the list.
import { useContext } from "react";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { stamp } from "@/features/health/format";
import { engineName } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import {
  jobCode,
  jobFailed,
  jobFinished,
  jobState,
  jobWork,
  type PairJob,
} from "./pair-jobs";

export function JobHistory({
  jobs,
  nameOf,
  onClose,
}: {
  jobs: PairJob[];
  nameOf: (node: string) => string;
  onClose: () => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent closeLabel={t("close")} className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{t("jobHistory")}</DialogTitle>
          <DialogDescription>{t("jobHistoryHelp")}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          {jobs.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              {t("jobHistoryEmpty")}
            </p>
          ) : (
            <ol className="job-history">
              {[...jobs].reverse().map((job) => {
                const { work, engine } = jobWork(job);
                const code = jobFailed(job) ? jobCode(job) : undefined;
                return (
                  <li
                    key={job.id}
                    data-tone={
                      !jobFinished(job)
                        ? "active"
                        : jobFailed(job)
                          ? "failed"
                          : "done"
                    }
                  >
                    <div className="job-history-head">
                      <strong>
                        <bdi>{job.name}</bdi>
                      </strong>
                      <span>
                        {t(work)}
                        {engine && (
                          <>
                            {" · "}
                            <bdi>{engineName(engine)}</bdi>
                          </>
                        )}
                      </span>
                      <time dateTime={job.created}>
                        {stamp(job.created, locale)}
                      </time>
                    </div>
                    <p className="job-history-state">{t(jobState(job))}</p>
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
                    <ul className="job-history-ends">
                      {job.steps.map((step) => (
                        <li key={step.node}>
                          <bdi>{nameOf(step.node)}</bdi>
                          <bdi dir="ltr">{step.service}</bdi>
                        </li>
                      ))}
                    </ul>
                  </li>
                );
              })}
            </ol>
          )}
        </DialogBody>
      </DialogContent>
    </Dialog>
  );
}
