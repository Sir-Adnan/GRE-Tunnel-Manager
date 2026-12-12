// Wire types for /api/optimize (see panel/internal/control/optimize.go).

export type OptimizeGroup =
  "conntrack" | "queues" | "relay" | "routing" | "nic";

/** How far the values go: light touch, the default, or high-load sizes. */
export type OptimizeLevel = "conservative" | "balanced" | "aggressive";
/** What the server is mostly for. */
export type OptimizeGoal = "general" | "users" | "latency" | "relay";

export type OptimizeProfile = { level: OptimizeLevel; goal: OptimizeGoal };

export type OptimizeKey = {
  group: OptimizeGroup | "previous";
  key: string;
  current: string;
  /** Value from before the panel first changed the key; absent when unmanaged. */
  before?: string;
  applied?: string;
  applied_group?: string;
  /** Another drop-in that sets the key too (the panel's file wins at boot). */
  other_file?: string;
  other_value?: string;
  /** Recommendation of the viewed profile; never worse than the original value. */
  recommended?: string;
  reason?: string;
  note?: Note;
};

/**
 * change: would improve; same: already the value; kept: the server's own
 * value is better; off: this profile leaves the key at its original value;
 * custom: a custom value; worse: a custom value worse than the original;
 * missing: not on this kernel.
 */
export type Note =
  "change" | "same" | "kept" | "off" | "custom" | "worse" | "missing";

export type OptimizeView = {
  memory: number;
  flows?: number;
  congestion: string[];
  steps: number;
  /** When the newest undo step was saved (Unix seconds). */
  last?: number;
  /** The profile applied last. */
  profile: OptimizeProfile;
  /** The profile the keys' recommendations belong to. */
  view: OptimizeProfile;
  /** Aggressive keeps balanced table and buffer sizes on a small server. */
  capped: boolean;
  file: string;
  import?: string;
  servertools: string[];
  keys: OptimizeKey[];
  cpus: number;
  /** Uplinks (default-route interfaces) with their receive queue count. */
  links: { name: string; rx_queues: number }[];
  /** The active auto-undo watch, or the last result of the day. */
  watch?: OptimizeWatch;
  /** Offered watch windows in minutes; empty while Health is off. */
  watch_minutes: number[];
};

/** Auto-undo: an outage of a healthy connection before `until` undoes the step. */
export type OptimizeWatch = {
  started: string;
  until: string;
  step: number;
  baseline: string[];
  result: "active" | "undone" | "kept" | "cancelled" | "failed";
  ended?: string;
  down?: string[];
  error?: string;
};

export type OptimizeChange = {
  group: OptimizeGroup;
  key: string;
  current?: string;
  value: string;
  reason: string;
  note: Note;
  other_file?: string;
  other_value?: string;
  /** Bounds for a custom value; absent when the key cannot be customized. */
  kind?: "number" | "triple" | "range" | "choice";
  min?: number;
  max?: number;
  choices?: string[];
};

export type OptimizePlan = {
  groups: OptimizeGroup[];
  profile: OptimizeProfile;
  changes: OptimizeChange[];
};
