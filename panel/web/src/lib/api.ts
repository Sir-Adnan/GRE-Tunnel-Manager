/** A destination: a literal address or a DNS name; port_last marks a one-to-one kernel port range. */
export type Target = {
  ip: string;
  port: number;
  port_last?: number;
  weight: number;
  backup?: boolean;
  return_at?: number;
  maintenance?: "drain" | "off";
};
export type DrainWindow = { index: number; start: number; end: number };
export type Connection = {
  destination_group?: string;
  drain_window?: DrainWindow;
  id: string;
  name: string;
  engine: string;
  protocol: string;
  bind: string;
  ports: string;
  strategy: string;
  sticky_seconds?: number;
  hash_seed?: number;
  hash_swap?: number;
  sticky_capacity?: number;
  enabled: boolean;
  snat: string;
  snat_pool?: string[];
  interface: string;
  targets: Target[];
  options: Record<string, string>;
  revision: string;
  status?: string;
  routing?: Routing;
  /** Create only: how several local ports map ("" each target's port, same, map). */
  port_mode?: "" | "same" | "map";
  remote_ports?: string;
  /** Addresses a DNS destination uses now (read only). */
  resolved?: Target[];
};
export type DNSName = {
  name: string;
  family: number;
  checked: number;
  every: number;
  mode: "all" | "first";
  addresses: string[];
  /** Lowest TTL of the last answer in seconds; 0 when unknown. */
  ttl?: number;
};
export type Routing = {
  version: 1;
  mode: "sni" | "http" | "https";
  certificate: string;
  rules: { host: string; prefix: string; target: number }[];
};
export type Resource = {
  id: string;
  engine: string;
  name: string;
  role: string;
  status: string;
  interface?: string;
  /** GRE: the far end's inner address. */
  peer?: string;
  description: string;
  configured: boolean;
  port?: number;
  /** GRE: this server's public end; reverse: its listen address. */
  bind?: string;
  /** GRE: the far end's public address. */
  remote?: string;
  protocol?: string;
  revision?: string;
  /** GRE: interface MTU and the /30 network inside the tunnel. */
  mtu?: number;
  inner?: string;
  /** GRE: replies from this end's inner addresses go back through the tunnel. */
  return_route?: boolean;
  /** GRE: the tunnel travels inside UDP on this port (GRE over UDP). */
  fou_port?: number;
  /** Reverse: the port its two ends meet on, and what carries it. */
  control?: number;
  transport?: string;
  /** Reverse: the service it ends at, on the end that sets it. */
  target?: string;
  /** Reverse destination: the entrance's public port, when it knows it. */
  public?: number;
  /** Start-at-boot state of the unit. */
  boot?: "enabled" | "disabled";
};
export type Option = {
  key: string;
  min?: number;
  max?: number;
  default: string;
  choices?: string[];
  format?: string;
};
export type Component = {
  id: string;
  installed: boolean;
  version?: string;
  peer_version?: string;
  compatibility?: string;
};
export type EngineProfile = {
  id: string;
  version_policy: string;
  validation: string;
  features: string[];
  limitations: string[];
};
export type Capability = {
  nft_policy?: boolean;
  pool_actions?: boolean;
  nft_capacity?: boolean;
  source_pool?: boolean;
  destination_groups?: boolean;
  id: string;
  protocols: string[];
  strategies: string[];
  options: Option[];
  scope: string;
};
export type Inventory = {
  presets?: Preset[];
  connections: Connection[];
  resources: Resource[];
  components: Component[];
  engine_profiles?: EngineProfile[];
  capabilities: Capability[];
  host: {
    hostname: string;
    os: string;
    addresses: string[];
    uptime: string;
    memory_total: number;
    memory_available: number;
    load: string;
    public_ip?: string;
  };
  version: string;
  demo: boolean;
  dns?: DNSName[];
};

export type Preset = {
  id: string;
  engine: string;
  label: Record<string, string>;
  help: Record<string, string>;
  protocol?: string;
  strategy?: string;
  options?: Record<string, string>;
  max_targets?: number;
  mtu?: number;
  transport?: string;
  mux?: boolean;
};
export type Session = {
  authenticated: boolean;
  session: { csrf: string; username: string; expires: string };
  demo: boolean;
};
export type Job = {
  id: string;
  action: string;
  state: string;
  result?: unknown;
  error?: string;
};
export type Metrics = {
  blocked?: Record<string, boolean>;
  settings: {
    enabled: boolean;
    interval: number;
    ids: string[];
    retention_hours?: number;
    /** Price of one GiB, for cost estimates; absent or 0 means none. */
    price?: number;
    currency?: string;
  };
  counters: Record<
    string,
    {
      received: number;
      sent: number;
      updated: string;
      source: string;
      baseline_received?: number;
      baseline_sent?: number;
      cycle_start?: string;
    }
  >;
  since: string;
  error?: string;
  revision: number;
  policies?: Record<string, TrafficPolicy>;
  /** The last name of everything counted, also after it was removed. */
  known?: Record<string, { name: string; engine: string; port?: string }>;
  forecasts?: Record<string, QuotaForecast>;
  history?: Record<
    string,
    { time: string; received: number; sent: number; cycle_start: string }[]
  >;
  cycles?: Record<
    string,
    { start: string; end: string; received: number; sent: number }[]
  >;
};
export type QuotaForecast = {
  per_day: number;
  /** When the quota fills at this pace; absent beyond a year. */
  full_at?: string;
};
/** One chart period: [received, sent] per id and time. */
export type UsageView = {
  range: string;
  /** Seconds per column. */
  step: number;
  times: number[];
  end: number;
  series: Record<string, [number, number][]>;
  previous: Record<string, [number, number]>;
  comparable: boolean;
  since?: string;
  retention_hours: number;
  spikes: { id: string; time: string; bytes: number; usual: number }[];
};
export type TrafficPolicy = {
  stop_on_limit?: boolean;
  label: string;
  limit: number;
  direction: "total" | "received" | "sent";
};
export type HostTelemetry = {
  time: string;
  window_seconds: number;
  cpu_percent: number | null;
  memory_total: number;
  memory_available: number;
  received_per_second: number | null;
  sent_per_second: number | null;
  interfaces: string[];
  error?: string;
};
/** Live per-connection throughput (GET metrics/live), bytes per second. */
export type TrafficLive = {
  time: string;
  /** 0 until two samples exist (first view, after a pause or a reset). */
  window_seconds: number;
  enabled: boolean;
  rates: Record<
    string,
    { received_per_second: number; sent_per_second: number }
  >;
  error?: string;
};
export type TrafficArchive = {
  id: string;
  history: {
    time: string;
    received: number;
    sent: number;
    cycle_start: string;
  }[];
  cycles: {
    start: string;
    end: string;
    received: number;
    sent: number;
    label?: string;
  }[];
};
let csrf = "";
export async function api<T>(
  path: string,
  body?: unknown,
  signal?: AbortSignal,
): Promise<T> {
  const response = await fetch(`/api/${path}`, {
    credentials: "same-origin",
    signal,
    headers:
      body === undefined
        ? {}
        : { "Content-Type": "application/json", "X-CSRF-Token": csrf },
    ...(body === undefined
      ? {}
      : { method: "POST", body: JSON.stringify(body) }),
  });
  // A proxy or gateway can answer with HTML; never hide the HTTP status behind
  // a JSON parse error.
  const value = await response.json().catch(() => undefined);
  if (!response.ok) {
    if (response.status === 401 && path !== "login")
      window.dispatchEvent(new Event("gtm:unauthorized"));
    throw new ApiError(
      value?.error || `HTTP ${response.status}`,
      response.status,
      value?.code_required === true,
    );
  }
  if (value === undefined) throw new ApiError("Invalid server response", 0);
  if (value.session?.csrf) csrf = value.session.csrf;
  return value as T;
}
export class ApiError extends Error {
  readonly status: number;
  /** The sign-in needs a two-factor code (password accepted). */
  readonly codeRequired: boolean;
  constructor(message: string, status: number, codeRequired = false) {
    super(message);
    this.status = status;
    this.codeRequired = codeRequired;
  }
}
// Network failures and gateway/busy answers are temporary. Authentication and
// request errors are final.
export function transient(error: unknown): boolean {
  if (error instanceof DOMException && error.name === "AbortError")
    return false;
  if (!(error instanceof ApiError)) return true;
  return (
    error.status === 0 ||
    error.status === 502 ||
    error.status === 503 ||
    error.status === 504
  );
}
const jobPollLimit = 30;
export async function operate(
  request: unknown,
  changed?: (job: Job) => void,
  path: "operations" | "backups/restore" = "operations",
): Promise<Job> {
  let job = await api<Job>(path, request);
  changed?.(job);
  // The job keeps running on the server while the browser polls. A brief
  // network or busy-panel failure must not be reported as a failed operation.
  let failures = 0;
  while (job.state === "running") {
    await new Promise((resolve) =>
      setTimeout(resolve, Math.min(1000 * 2 ** failures, 8000)),
    );
    try {
      job = await api<Job>(`jobs/${job.id}`);
      failures = 0;
    } catch (error) {
      if (!transient(error) || ++failures > jobPollLimit) throw error;
      continue;
    }
    changed?.(job);
  }
  if (job.state === "failed") throw new Error(job.error || "Operation failed");
  return job;
}
export function bytes(value: number): string {
  if (!value) return "0 B";
  const unit = Math.min(Math.floor(Math.log(value) / Math.log(1024)), 4);
  return `${(value / 1024 ** unit).toLocaleString("en", { maximumFractionDigits: 1 })} ${["B", "KiB", "MiB", "GiB", "TiB"][unit]}`;
}
export function endpoint(ip: string, port: number | string): string {
  return ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`;
}
