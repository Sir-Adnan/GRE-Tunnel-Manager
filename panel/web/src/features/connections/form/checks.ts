// What stops a connection from being saved, as message keys. The server
// checks everything again; these say it at the field, and also after another
// engine made a value on another step unusable. Framework-free.
import type { Connection } from "../../../lib/api";
import { isKernel } from "../../../lib/kernel-engines.ts";
import {
  isHostname,
  parseSpans,
  remoteSpans,
  spanLength,
} from "../../../lib/ports.ts";

const local = (c: Connection) => parseSpans(c.ports, isKernel(c.engine));

/** The local ports, for this engine. */
export function portsProblem(c: Connection) {
  const { error } = local(c);
  return error ? `portsError_${error}` : "";
}

/** The remote ports of a mapped range. */
export function remoteProblem(c: Connection) {
  if (c.port_mode !== "map") return "";
  const { spans, error } = local(c);
  if (error) return "";
  const remote = remoteSpans(spans, "map", c.remote_ports || "", 0);
  if (remote.error) return `portsError_${remote.error}`;
  // iptables keeps port numbers; only nftables moves a range to other ones.
  const shifted = remote.spans.some(
    (s, i) => spanLength(s) > 1 && s.first !== spans[i].first,
  );
  return c.engine === "iptables" && shifted ? "portsError_mapShift" : "";
}

/** Kernel forwards cannot mix IPv4 and IPv6. */
export function mixedFamilies(c: Connection) {
  if (!isKernel(c.engine)) return false;
  const v6 = c.bind.includes(":");
  return c.targets.some(
    (t) => t.ip && !isHostname(t.ip) && t.ip.includes(":") !== v6,
  );
}

/** How many connections the ports are saved as: one per range in the kernel, one per port on a relay. */
export const savedParts = (c: Connection) => local(c).spans.length;

export function singleRemotePorts(c: Connection) {
  if (!c.port_mode)
    return !c.targets.some((t) => t.port_last && t.port_last > t.port);
  return !(c.port_mode === "same" ? c.ports : c.remote_ports || "").includes(
    "-",
  );
}

export function sourceProblem(c: Connection) {
  const pool = c.snat_pool;
  if (!pool) return "";
  if (
    c.engine !== "nftables" ||
    c.bind.includes(":") ||
    c.snat !== "masquerade" ||
    pool.length < 2 ||
    pool.length > 16 ||
    new Set(pool).size !== pool.length ||
    pool.some((ip) => ip.includes(":"))
  )
    return "sourceInvalid";
  return "";
}

/** The first problem of the whole form and the step it is on. */
export function blocker(
  c: Connection,
): { step: 0 | 1; message: string } | undefined {
  const ports = portsProblem(c) || remoteProblem(c);
  if (ports) return { step: 0, message: ports };
  if (c.targets.some((t) => !t.ip))
    return { step: 1, message: "targetNoAddress" };
  if (sourceProblem(c)) return { step: 1, message: "sourceInvalid" };
  if (mixedFamilies(c)) return { step: 1, message: "mixedFamilies" };
  if (c.strategy === "stable64" && !c.bind.includes(":"))
    return { step: 1, message: "srvStableIPv6" };
  if (
    c.sticky_capacity != null &&
    (!c.sticky_seconds ||
      ![8192, 32768, 65536, 131072, 262144].includes(c.sticky_capacity))
  )
    return { step: 1, message: "nftPolicyInvalid" };
  const backup = c.targets.some((t) => t.backup);
  if (backup || c.sticky_seconds != null) {
    if (c.engine !== "nftables" || c.targets.length < 2)
      return { step: 1, message: "nftPolicyInvalid" };
    if (c.targets.some((t) => isHostname(t.ip)))
      return { step: 1, message: "nftLiteral" };
    if (c.targets.every((t) => t.backup))
      return { step: 1, message: "nftPrimaryRequired" };
    if (c.sticky_seconds != null) {
      if (
        !["random", "roundrobin"].includes(c.strategy) ||
        !Number.isInteger(c.sticky_seconds) ||
        c.sticky_seconds < 5 ||
        c.sticky_seconds > 604800
      )
        return { step: 1, message: "nftTTLRange" };
      if (
        !singleRemotePorts(c) ||
        (c.bind.includes(":") &&
          !c.port_mode &&
          c.targets.some((t) => t.port !== c.targets[0].port))
      )
        return { step: 1, message: "nftPorts" };
    }
  }
  if (c.targets.some((t) => t.maintenance)) {
    if (c.engine !== "nftables") return { step: 1, message: "srvTargetEngine" };
    if (c.targets.some((t) => isHostname(t.ip)))
      return { step: 1, message: "srvTargetLiteral" };
    if (c.targets.every((t) => t.maintenance))
      return { step: 1, message: "srvTargetActive" };
    if (c.targets.some((t) => t.maintenance === "off") && !singleRemotePorts(c))
      return { step: 1, message: "srvTargetPorts" };
  }
  return undefined;
}
