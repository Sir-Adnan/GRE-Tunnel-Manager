export type BackupInput = {
  password?: string;
  archive?: string;
  /** A snapshot saved on this server, restored in place of a file. */
  snapshot?: string;
  include_traffic: boolean;
  include_settings?: boolean;
  /** Turn on, in stages, everything that was on in the source. */
  activate?: boolean;
  addresses?: Record<string, string>;
  interfaces?: Record<string, string>;
  revision?: string;
};

export type BackupItem = {
  id: string;
  name: string;
  kind: "gre" | "reverse" | "forward";
  on: boolean;
  engine: string;
  summary: string;
};

/** Something the source bound itself to: here or not, and what replaces it. */
export type BackupLocal = { value: string; here: boolean; suggest?: string };

export type BackupReview = {
  created: string;
  host: string;
  version: string;
  revision: string;
  items: BackupItem[];
  addresses: string[];
  interfaces: string[];
  certificates: string[];
  traffic: boolean;
  settings: boolean;
  blockers: string[];
  dns_policies?: number;
  local: BackupLocal[];
  local_interfaces: BackupLocal[];
  engines: string[];
};

export type RestoreState =
  "waiting" | "running" | "ok" | "failed" | "paused" | "off";

export type RestoreStep = {
  id: string;
  name: string;
  kind:
    "save" | "engine" | "gre" | "reverse" | "forward" | "traffic" | "settings";
  engine?: string;
  state: RestoreState;
  code?: string;
  detail?: string;
};

export type RestoreRun = {
  started: string;
  ended?: string;
  host: string;
  activate: boolean;
  steps: RestoreStep[];
};

export const maxBackupBytes = 28 * 1024 * 1024;

// Download data is already encrypted by the broker. Never put recovery contents
// or passwords in localStorage, routes or a persistent frontend cache.
export function downloadBackup(filename: string, archive: string) {
  const url = URL.createObjectURL(
    new Blob([archive], { type: "application/json" }),
  );
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function migrationValues(values: Record<string, string>) {
  return Object.fromEntries(
    Object.entries(values)
      .filter(([from, to]) => to.trim() && to.trim() !== from)
      .map(([from, to]) => [from, to.trim()]),
  );
}

/** The replacements the server proposed for names it does not have. */
export function proposedValues(items: BackupLocal[]) {
  return Object.fromEntries(
    items
      .filter((item) => !item.here && item.suggest)
      .map((item) => [item.value, item.suggest!]),
  );
}

/** Local names that are missing here and still have no replacement. */
export function unresolved(
  items: BackupLocal[],
  values: Record<string, string>,
) {
  return items
    .filter((item) => !item.here && !values[item.value]?.trim())
    .map((item) => item.value);
}

export type RestoreStage = {
  kind: RestoreStep["kind"];
  steps: RestoreStep[];
  state: RestoreState;
  done: number;
  /** Without the items that stay off, unless nothing else is here. */
  total: number;
};

const stageOrder: RestoreStep["kind"][] = [
  "save",
  "engine",
  "gre",
  "reverse",
  "forward",
  "traffic",
  "settings",
];

/** Groups the steps by stage, in the order the server runs them. */
export function restoreStages(run: RestoreRun): RestoreStage[] {
  return stageOrder
    .map((kind) => {
      const steps = run.steps.filter((step) => step.kind === kind);
      const has = (state: RestoreState) =>
        steps.some((step) => step.state === state);
      const state: RestoreState = has("running")
        ? "running"
        : has("waiting")
          ? "waiting"
          : has("failed")
            ? "failed"
            : has("paused")
              ? "paused"
              : has("ok")
                ? "ok"
                : "off";
      return {
        kind,
        steps,
        state,
        done: steps.filter((step) => step.state === "ok").length,
        total:
          steps.filter((step) => step.state !== "off").length || steps.length,
      };
    })
    .filter((stage) => stage.steps.length > 0);
}

export type RestoreTally = {
  total: number;
  finished: number;
  ok: number;
  failed: number;
  paused: number;
  off: number;
  running: boolean;
  /** 0–100 for the bar; items that stay off by choice do not count. */
  percent: number;
};

export function restoreTally(run: RestoreRun): RestoreTally {
  const count = (state: RestoreState) =>
    run.steps.filter((step) => step.state === state).length;
  const off = count("off");
  const total = run.steps.length - off;
  const ok = count("ok");
  const failed = count("failed");
  const paused = count("paused");
  const finished = ok + failed + paused;
  return {
    total,
    finished,
    ok,
    failed,
    paused,
    off,
    running: run.steps.length > 0 && !run.ended,
    percent: total ? Math.round((finished / total) * 100) : 100,
  };
}
