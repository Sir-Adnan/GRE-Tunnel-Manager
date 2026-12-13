// Paired jobs: one tunnel (or change) made on two servers by the hub.
// Framework-free, so node tests import it.

export type PairJobStep = {
  node: string;
  service: string;
  stage: string;
  result?: { state: string; code?: string };
  deadline?: string;
};
export type PairJob = {
  id: string;
  name: string;
  kind: string;
  revision: string;
  state: string;
  created: string;
  steps: PairJobStep[];
  /** Why it failed, and the server it failed on. */
  reason?: string;
  reason_node?: string;
};

export const jobFinished = (j: Pick<PairJob, "state">) =>
  ["succeeded", "rolled_back", "needs_attention"].includes(j.state);

/** A failed job stays in sight for this long. */
export const FAILURE_SHOWN = 30 * 60 * 1000;

export const jobFailed = (j: Pick<PairJob, "state">) =>
  jobFinished(j) && j.state !== "succeeded";

/** Jobs worth showing at the top of a page: under way, or failed lately. */
export const jobsInSight = (jobs: PairJob[], now: number) =>
  jobs.filter(
    (j) =>
      !jobFinished(j) ||
      j.state === "needs_attention" ||
      (jobFailed(j) && now - Date.parse(j.created) < FAILURE_SHOWN),
  );

/** How far a job is, 0–1, for a progress bar. */
export function jobProgress(j: Pick<PairJob, "state" | "steps">): number {
  const done = j.steps.filter((s) => s.result && s.result.state !== "failed");
  const part = done.length / Math.max(j.steps.length, 1) / 4;
  switch (j.state) {
    case "queued":
      return 0.04;
    case "preparing":
      return 0.1 + part;
    case "applying":
      return 0.4 + part;
    case "awaiting_confirmation":
    case "confirming":
      return 0.8 + part / 2;
    default:
      return 1;
  }
}

/** Why it failed; jobs of older releases only have their steps' codes. */
export const jobCode = (j: Pick<PairJob, "steps" | "reason">) =>
  j.reason ?? j.steps.find((s) => s.result?.code)?.result?.code;

/**
 * What a job does, as a message key, and the engine it is about. A change of
 * an existing tunnel names the tunnel's service on each server.
 */
export function jobWork(j: Pick<PairJob, "kind" | "steps">): {
  work: string;
  engine?: string;
} {
  const service = j.steps[0]?.service ?? "";
  const engine = service.startsWith("gre")
    ? "gre"
    : service.match(/^gtm-([a-z]+)-/)?.[1];
  if (j.kind.startsWith("link-"))
    return { work: `job_${j.kind.slice(5)}`, engine };
  if (j.kind === "readdress") return { work: "job_readdress" };
  if (j.kind === "gre-mtu") return { work: "job_mtu", engine: "gre" };
  return { work: "job_create", engine: j.kind };
}

/** A job's state as a message key: a change is not "created", it is applied. */
export const jobState = (j: Pick<PairJob, "kind" | "state" | "steps">) =>
  jobWork(j).work !== "job_create" &&
  ["applying", "confirming", "succeeded", "rolled_back"].includes(j.state)
    ? `job_${j.state}`
    : `pair_${j.state}`;

/** Jobs under way that touch this tunnel, so the list keeps its buttons off. */
export const jobTouches = (
  j: Pick<PairJob, "state" | "steps">,
  ends: readonly { node: string; service: string }[],
) =>
  !jobFinished(j) &&
  ends.some((end) =>
    j.steps.some(
      (s) => s.node === end.node && s.service.split(" ")[0] === end.service,
    ),
  );
