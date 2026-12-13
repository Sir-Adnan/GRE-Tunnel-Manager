// GRE tunnel rules shared by the GRE page, its dialogs and the health page.
// They mirror the engine's checks (src/link_edit.sh), which run again on the
// server under its lock.
import type { Connection, Resource } from "../../lib/api";
import { maxMTU, validIP } from "../wizard/model.ts";

/** The largest MTU the engine accepts for a peer address. */
export const maxMtu = maxMTU;
/** A plain IPv4 or IPv6 address (the server checks the details again). */
export const addressValid = validIP;

export const GRE_BATCH_MAX = 32;

/** The largest MTU of a tunnel inside UDP (src/gre_options.sh). */
export const FOU_MAX_MTU = 1464;

/** A suggested UDP port for tunnel ID; the same on both servers. */
export function defaultFouPort(id: number): number {
  return 5500 + id;
}

/** Why GRE over UDP cannot be used with these settings, or "" if it can. */
export function fouProblem(
  remote: string,
  mtu: number,
  port: number,
): "" | "v6" | "mtu" | "port" {
  if (remote.includes(":")) return "v6";
  if (mtu > FOU_MAX_MTU) return "mtu";
  if (!Number.isInteger(port) || port < 1024 || port > 65535) return "port";
  return "";
}

/** The numeric tunnel ID of a GRE resource (gre-tun-N). */
export function greId(resource: Pick<Resource, "id">): number {
  return Number(resource.id.replace(/^gre-tun-/, ""));
}

/** The default /30 network inside tunnel ID, used unless one was chosen. */
export function defaultInner(id: number): string {
  return `10.0.${id}.0`;
}

function octets(ip: string): number[] | undefined {
  const parts = ip.split(".");
  if (parts.length !== 4) return undefined;
  const values = parts.map((p) =>
    /^(0|[1-9][0-9]{0,2})$/.test(p) ? Number(p) : NaN,
  );
  return values.every((v) => v <= 255) ? values : undefined;
}

/** A private IPv4 /30 network address, or empty for the default. */
export function innerValid(value: string): boolean {
  if (value === "") return true;
  const o = octets(value);
  if (!o || o[3] % 4 !== 0) return false;
  return (
    o[0] === 10 ||
    (o[0] === 172 && o[1] >= 16 && o[1] <= 31) ||
    (o[0] === 192 && o[1] === 168) ||
    (o[0] === 100 && o[1] >= 64 && o[1] <= 127)
  );
}

/** The /30 network an IPv4 address belongs to. */
export function networkOf(ip: string): string | undefined {
  const o = octets(ip);
  return o && `${o[0]}.${o[1]}.${o[2]}.${o[3] & 252}`;
}

/** IDs not used by any GRE tunnel here, from start upwards. */
export function freeIds(
  resources: Resource[],
  count: number,
  start = 1,
): number[] {
  const used = new Set(resources.filter((r) => r.engine === "gre").map(greId));
  const ids: number[] = [];
  for (let id = Math.max(1, start); id <= 250 && ids.length < count; id++) {
    if (!used.has(id)) ids.push(id);
  }
  return ids;
}

/**
 * Connections that would lose their path with this tunnel: forwards whose
 * outgoing interface is the tunnel or whose destination is inside it.
 */
export function dependents(
  resource: Resource,
  connections: Connection[],
): Connection[] {
  if (resource.engine !== "gre") return [];
  const id = greId(resource);
  const inner = resource.inner || defaultInner(id);
  const v6 = `fd00:${id}::`;
  return connections.filter(
    (c) =>
      (resource.interface && c.interface === resource.interface) ||
      c.targets.some((target) =>
        target.ip.includes(":")
          ? target.ip.toLowerCase().startsWith(v6)
          : networkOf(target.ip) === inner,
      ),
  );
}

/** What the other server enters for this tunnel, as [message key, value]. */
export function grePeer(r: Resource): [string, string][] {
  const id = greId(r);
  const inner = r.inner || defaultInner(id);
  return [
    ["role", r.role === "iran" ? "kharej" : "iran"],
    ["tunnelID", String(id)],
    ["greLocalIP", r.remote ?? ""],
    ["peerIP", r.bind ?? ""],
    ["mtu", String(r.mtu ?? "")],
    // The default network follows from the number.
    ...(inner === defaultInner(id)
      ? []
      : ([["greInner", `${inner}/30`]] as [string, string][])),
    ...(r.fou_port
      ? ([["greFouPort", String(r.fou_port)]] as [string, string][])
      : []),
  ];
}

/** One peer per line; blank lines and # comments are skipped. */
export function parseRemotes(text: string): string[] {
  return text
    .split("\n")
    .map((line) => line.replace(/#.*/, "").trim())
    .filter(Boolean);
}
