// Moving a connection to another engine: everything both engines understand
// stays (ports, every destination with its port and weight, name, on/off) and
// the rest is fitted or set aside. Framework-free; tests/engine-change.test.mjs.
import type { Capability, Connection, Target } from "../../../lib/api";
import { isKernel } from "../../../lib/kernel-engines.ts";
import { isHostname } from "../../../lib/ports.ts";

/** What the person chose, also when the current engine cannot do it. */
export type Intent = Pick<Connection, "protocol" | "strategy" | "bind">;
/** Settings only one engine has; they come back when it is chosen again. */
export type EngineSettings = Pick<
  Connection,
  "options" | "routing" | "snat_pool" | "sticky_seconds" | "sticky_capacity"
>;

export const intentOf = (c: Connection): Intent => ({
  protocol: c.protocol,
  strategy: c.strategy,
  bind: c.bind,
});

/** The wanted method, or the closest one this engine has for COUNT destinations. */
export function fitStrategy(wanted: string, count: number, cap: Capability) {
  const several = cap.strategies.filter((s) => s !== "single");
  if (count < 2 || !several.length) return "single";
  if (wanted === "single") return several[0];
  return (
    [wanted, "roundrobin", "random"].find((s) => several.includes(s)) ??
    several[0]
  );
}

const anyAddress = (bind: string) => bind === "0.0.0.0" || bind === "::";

/** Kernel rules stay in one address family, so "every address" follows the first literal destination. */
export function fitBind(wanted: string, engine: string, targets: Target[]) {
  if (!isKernel(engine) || !anyAddress(wanted)) return wanted;
  const literal = targets.find((t) => t.ip && !isHostname(t.ip));
  return literal ? (literal.ip.includes(":") ? "::" : "0.0.0.0") : wanted;
}

/** The PROXY header a destination expects keeps arriving after HAProxy ↔ Realm. */
function proxyHeader(from: Connection, to: string): Record<string, string> {
  if (from.engine === "haproxy" && to === "realm") {
    const version = { v1: "1", v2: "2" }[from.options.proxy ?? ""];
    return version ? { send_proxy: "true", send_proxy_version: version } : {};
  }
  if (from.engine === "realm" && to === "haproxy")
    return from.options.send_proxy === "true"
      ? { proxy: from.options.send_proxy_version === "1" ? "v1" : "v2" }
      : {};
  return {};
}

/** "haproxy-443" was named by the panel, so the name follows the engine. */
const renamed = (c: Connection, engine: string) =>
  new RegExp(`^${c.engine}-\\d+$`).test(c.name)
    ? engine + c.name.slice(c.engine.length)
    : c.name;

export function moveToEngine(
  current: Connection,
  cap: Capability,
  {
    intent,
    saved,
    defaults,
    existing,
  }: {
    intent: Intent;
    /** This engine's own settings from before, when it was used in this form. */
    saved?: EngineSettings;
    defaults: Record<string, string>;
    /** A saved connection or its copy, whose destinations may be watched already. */
    existing: boolean;
  },
): Connection {
  const several = current.targets.length > 1;
  const routing = saved?.routing;
  return {
    ...current,
    name: renamed(current, cap.id),
    engine: cap.id,
    ...(cap.source_pool && saved?.snat_pool && current.snat === "masquerade"
      ? { snat_pool: saved.snat_pool }
      : current.snat_pool
        ? { snat_pool: undefined }
        : {}),
    ...(cap.nft_policy &&
    several &&
    saved?.sticky_seconds &&
    ["random", "roundrobin"].includes(intent.strategy)
      ? {
          sticky_seconds: saved.sticky_seconds,
          sticky_capacity: saved.sticky_capacity,
        }
      : current.sticky_seconds != null
        ? { sticky_seconds: undefined, sticky_capacity: undefined }
        : {}),
    protocol: cap.protocols.includes(intent.protocol)
      ? intent.protocol
      : cap.protocols[0],
    strategy: fitStrategy(intent.strategy, current.targets.length, cap),
    bind: fitBind(intent.bind, cap.id, current.targets),
    options: saved?.options ?? {
      ...defaults,
      ...proxyHeader(current, cap.id),
      // Health failover covers kernel forwards only; HAProxy checks itself.
      ...(cap.id === "haproxy" && several && existing
        ? { check_mode: "tcp" }
        : {}),
    },
    // Rules name destinations by position: keep them only while they fit.
    routing: routing?.rules.every((r) => r.target <= current.targets.length)
      ? routing
      : undefined,
  };
}

export type EngineNote = {
  /** Message key: engNote_<id>. */
  id: string;
  tone: "kept" | "info" | "warning";
  values?: Record<string, string | number>;
};

const sendsProxy = (c: Connection) =>
  c.engine === "haproxy"
    ? ["v1", "v2"].includes(c.options.proxy ?? "")
    : c.options.send_proxy === "true" || c.options.accept_proxy === "true";

/** What a saved connection keeps and loses on its new engine. */
export function engineNotes(from: Connection, to: Connection): EngineNote[] {
  if (from.engine === to.engine) return [];
  const count = to.targets.length;
  const several = count > 1;
  const notes: EngineNote[] = [
    several
      ? { id: "keptMany", tone: "kept", values: { n: count } }
      : { id: "keptOne", tone: "kept" },
  ];
  if (from.protocol !== "tcp" && to.protocol === "tcp")
    notes.push({ id: "udpLost", tone: "warning" });
  if (from.snat_pool && !to.snat_pool)
    notes.push({ id: "sourceLost", tone: "warning" });
  if (from.routing && !to.routing)
    notes.push({ id: "routingLost", tone: "warning" });
  if (sendsProxy(from) && !sendsProxy(to))
    notes.push({ id: "proxyLost", tone: "warning" });
  if (!from.bind.includes(":") && to.bind === "::")
    notes.push({ id: "bindV6", tone: "warning" });
  if (several) {
    if (from.strategy === "failover" && to.strategy !== "failover")
      notes.push({
        id: isKernel(to.engine) ? "failoverKernel" : "failoverRealm",
        tone: "warning",
      });
    else {
      if (from.strategy !== "single" && from.strategy !== to.strategy)
        notes.push({
          id: "strategy",
          tone: "info",
          values: { from: from.strategy, to: to.strategy },
        });
      if (to.engine === "haproxy" && to.options.check_mode === "tcp")
        notes.push({ id: "checksHAProxy", tone: "info" });
      if (isKernel(to.engine) && !isKernel(from.engine))
        notes.push({ id: "checksKernel", tone: "info" });
      if (to.engine === "realm")
        notes.push({ id: "checksRealm", tone: "info" });
    }
  }
  // A copy starts beside the original, whose connections stay open.
  if (to.id && from.enabled && to.enabled)
    notes.push({ id: "reconnect", tone: "info" });
  return notes;
}
