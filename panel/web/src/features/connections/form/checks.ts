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

/** The first problem of the whole form and the step it is on. */
export function blocker(
  c: Connection,
): { step: 0 | 1; message: string } | undefined {
  const ports = portsProblem(c) || remoteProblem(c);
  if (ports) return { step: 0, message: ports };
  if (c.targets.some((t) => !t.ip))
    return { step: 1, message: "targetNoAddress" };
  if (mixedFamilies(c)) return { step: 1, message: "mixedFamilies" };
  return undefined;
}
