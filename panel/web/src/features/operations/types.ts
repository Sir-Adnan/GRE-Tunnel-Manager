// Wire types for /api/health and /api/maintenance (see panel/internal/health and maintenance).

export type HealthStatus = "up" | "degraded" | "down" | "unknown";

export type HealthMethod =
  "auto" | "tcp" | "icmp" | "tls" | "http" | "https" | "passive" | "hybrid";
export type HealthCheck = {
  method: HealthMethod;
  port?: number;
  name?: string;
};
export type HealthSettings = {
  checks?: Record<string, HealthCheck>;
  enabled: boolean;
  interval: number;
  fail_threshold: number;
  recover_threshold: number;
  latency_warn_ms: number;
  retention_days: number;
  /** Kernel forwards whose dead destinations stop getting new flows. */
  failover: string[];
  failover_interval: number;
  failback_delay: number;
  flap_guard: boolean;
  /** Owners that are not probed. */
  ignore?: string[];
  /** Owners whose outages are not sent to the webhook or Telegram. */
  quiet?: string[];
  /** Averages in percent that count as high for this long; 0 is off. */
  snat_watch?: string;
  load: LoadLimits;
};

export type LoadResource = "cpu" | "memory" | "disk";
export type LoadLimits = Record<LoadResource, number> & { minutes: number };

/** One check: r is the round trip in ms (-1 failed), j jitter in ms, l lost pings in %. */
export type HealthPoint = {
  t: number;
  r: number;
  j?: number | null;
  l?: number;
};

/** How a path behaved over the last hour. */
export type HealthQuality = {
  ping_ms: number;
  jitter_ms?: number;
  loss: number;
  checks: number;
};

export type HealthTarget = {
  recovery?: { held?: boolean };
  return_after?: string;
  key: string;
  owner: string;
  name: string;
  engine: string;
  /** link: the connection a reverse tunnel's two ends keep open. */
  kind: Exclude<HealthMethod, "auto" | "hybrid"> | "service" | "link";
  method?: HealthMethod;
  activity?: "both" | "one" | "idle" | "unknown";
  server_name?: string;
  /** link: the far server's address, as connected. */
  peer?: string;
  address?: string;
  port?: number;
  unit?: string;
  status: HealthStatus;
  since: string;
  checked?: string;
  rtt_ms?: number;
  error?: string;
  recent: HealthPoint[];
  uptime_24h: number | null;
  /** Share of failed checks in 24 h (packet loss for pings). */
  loss_24h?: number;
  /** "haproxy" when the relay's own health check supplied the result. */
  via?: string;
  sessions?: number;
  backup?: boolean;
};

export type HealthOwner = {
  owner: string;
  name: string;
  engine: string;
  status: HealthStatus;
  since: string;
  latency_ms?: number;
  quality?: HealthQuality;
  uptime_24h: number | null;
  uptime_7d: number | null;
  uptime_30d: number | null;
  hours: (number | null)[];
  days: (number | null)[];
  targets: HealthTarget[];
};

export type Outage = {
  id: number;
  key: string;
  owner: string;
  name: string;
  engine: string;
  endpoint: string;
  start: string;
  end?: string;
  reason?: string;
};

export type HostPressure = {
  network?: {
    core?: number;
    peak_softirq?: number;
    dropped?: number;
    squeezed?: number;
  };
  time: string;
  conntrack_count?: number;
  conntrack_max?: number;
  conntrack_percent?: number;
  conntrack_buckets?: number;
  tcp_established_timeout?: number;
  conntrack_deltas_ready?: boolean;
  drops: number;
  early_drops: number;
  insert_failed: number;
  cpu_percent?: number;
  steal_percent?: number;
  softirq_percent?: number;
  iowait_percent?: number;
  memory_percent?: number;
  disk_percent?: number;
  conntrack_cli: boolean;
  hints: string[];
};

/** This server's own connection over the last hour. */
export type ServerLine = {
  /** The provider's gateway: the first step of every path. */
  gateway?: string;
  /** Lost pings to the gateway in percent; absent when it takes none. */
  loss?: number;
  ping_ms?: number;
  sent: number;
  received_bps?: number;
  transmitted_bps?: number;
  peak_bps?: number;
  /** Receive queues of the network card. */
  queues?: number;
  cpus?: number;
  /** "gateway": lost on the first step; "network": every path loses packets. */
  trouble?: "gateway" | "network";
  affected?: string[];
  path_loss?: number;
};

export type HealthView = {
  signals?: {
    conntrack_high?: boolean;
    traffic?: "surge" | "dip";
    rate_bps?: number;
    ready?: boolean;
    baseline_bps?: number;
    repeated?: Record<
      string,
      { owner: string; endpoint: string; count: number }
    >;
  };
  port_watch?: {
    owner: string;
    time: string;
    status: "ok" | "below" | "ignored" | "missing" | "busy" | "unavailable";
    high?: boolean;
    peak?: { protocol: string; endpoint: string; source: string; used: number };
  };
  conntrack_cli?: boolean;
  settings: HealthSettings;
  revision: number;
  time: string;
  timezone: string;
  summary: {
    owners: number;
    up: number;
    degraded: number;
    down: number;
    unknown: number;
    open_outages: number;
    uptime_24h: number | null;
    uptime_7d: number | null;
    latency_ms?: number;
    /** The last hour of every monitored path. */
    jitter_ms?: number;
    loss?: number;
  };
  owners: HealthOwner[];
  /** What on the server itself has been busy for minutes. */
  load: { resource: LoadResource; percent: number; since: string }[];
  outages: Outage[];
  host?: HostPressure;
  line?: ServerLine;
  failover: Record<string, FailoverStatus>;
};

export type FailoverStatus = {
  flow_reset?: string;
  /** 1-based destination positions that receive no new flows. */
  excluded: number[];
  changed?: string;
  message?: string;
  error?: string;
};

/** New connections per destination since the forward's rules were applied. */
export type FlowCounts = {
  revision?: string;
  epoch?: string;
  owner: string;
  total: number;
  destinations: number[];
  traffic: {
    endpoint: string;
    maintenance?: "drain" | "off";
    out?: number;
    back?: number;
  }[];
  time: string;
};

export type PortReport = {
  time: string;
  status: "ok" | "busy" | "missing" | "unavailable";
  groups: number;
  reference: number;
  peaks: { protocol: string; endpoint: string; source: string; used: number }[];
};
export type EventReport = Pick<
  HostPressure,
  "time" | "drops" | "early_drops" | "insert_failed"
> & { available: boolean };

export type MTUResult = {
  address: string;
  interface_mtu: number;
  path_mtu: number;
  probes: number;
  failed?: number[];
  duration_ms: number;
};

export type ReportRow = {
  owner: string;
  name: string;
  engine: string;
  checks: number;
  uptime: number | null;
  outages: number;
  downtime_seconds: number;
  latency_ms?: number;
  latency_max_ms?: number;
  jitter_ms?: number;
  removed?: boolean;
};

export type HealthReport = {
  start: string;
  end: string;
  offset: number;
  weeks: number;
  complete: boolean;
  generated: string;
  timezone: string;
  rows: ReportRow[];
  uptime: number | null;
  outages: number;
  downtime_seconds: number;
  longest?: Outage;
  host: {
    cpu_percent?: number;
    steal_percent?: number;
    softirq_percent?: number;
    conntrack_peak_percent?: number;
    drops: number;
  };
  maintenance: MaintenanceEntry[];
  traffic: Record<string, { received: number; sent: number }>;
};

export type Action = "refresh" | "restart" | "reboot";
export type TriggerKind = "interval" | "daily" | "weekly" | "uptime" | "health";

export type Trigger = {
  kind: TriggerKind;
  hours?: number;
  times?: string[];
  days?: number[];
  uptime_days?: number;
  condition?: "down" | "latency";
  minutes?: number;
  latency_ms?: number;
};

export type Guards = {
  window?: string;
  quiet_mbps?: number;
  quiet_wait?: number;
  quiet_timeout?: "run" | "skip" | "";
  cooldown: number;
  max_per_day: number;
  min_uptime?: number;
  notice?: number;
  stagger?: number;
};

export type Plan = {
  id: string;
  name: string;
  enabled: boolean;
  action: Action;
  scope: string[];
  trigger: Trigger;
  guards: Guards;
  dry_run: boolean;
  created?: string;
};

export type Pending = {
  reason: string;
  detail?: string;
  owners: string[];
  since: string;
  run_at: string;
  deadline?: string;
  manual?: boolean;
};

export type PlanView = Plan & {
  state: {
    next?: string;
    last?: string;
    last_result?: string;
    runs_today: number;
    pending?: Pending;
    note?: string;
  };
};

export type MaintenanceEntry = {
  id: number;
  plan: string;
  plan_name: string;
  action: Action;
  owner?: string;
  owner_name?: string;
  engine?: string;
  reason: string;
  started: string;
  ended: string;
  result: "ok" | "failed" | "skipped" | "dry-run" | "cancelled" | "rebooting";
  message?: string;
};

export type MaintenanceView = {
  settings: { enabled: boolean; timezone: string };
  revision: number;
  time: string;
  plans: PlanView[];
  history: MaintenanceEntry[];
  uptime_seconds: number;
  health_enabled: boolean;
  conntrack_cli: boolean;
};

/** One connection or resource a plan can act on. */
export type Owner = { id: string; name: string; engine: string };
