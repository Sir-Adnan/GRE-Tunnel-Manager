// Server DNS planning: where this server is, the suggested providers for that
// role, the servers to apply (primary first, then a backup provider) and the
// refresh interval of domain destinations. Pure functions, tested in Node.

export type DNSPreset = {
  id: string;
  name: string;
  group: "global" | "iran";
  servers: string[];
  ipv6: string[];
  /** Certificate name for DNS-over-TLS; absent when not offered. */
  tls?: string;
};
export type DNSProbe = {
  server: string;
  ok: number;
  tried: number;
  rtt_ms: number;
  error?: string;
  /** ok, wrong (a fixed address came back changed) or nxdomain (a missing name got an address). */
  check?: "ok" | "wrong" | "nxdomain";
};
export type ServerRole = "iran" | "abroad";
export type EncryptedDNS = "off" | "opportunistic" | "strict";
export type DNSSuggestion = {
  primary: string;
  backup?: string;
  tls: EncryptedDNS;
};

/** This server's side from its GRE tunnels; undefined with none or both. */
export function serverRole(
  resources: { engine: string; role: string }[],
): ServerRole | undefined {
  const roles = new Set(
    resources.filter((r) => r.engine === "gre").map((r) => r.role),
  );
  if (roles.has("iran") && !roles.has("kharej")) return "iran";
  if (roles.has("kharej") && !roles.has("iran")) return "abroad";
  return undefined;
}

/** Whether a probe answered and its answers were not changed. */
export const trustworthy = (probe?: DNSProbe) =>
  !!probe &&
  probe.ok > 0 &&
  probe.check !== "wrong" &&
  probe.check !== "nxdomain";

/** Tested presets of a group with trustworthy answers, fastest first. */
function ranked(
  presets: DNSPreset[],
  probes: Record<string, DNSProbe>,
  group: DNSPreset["group"],
): DNSPreset[] {
  return presets
    .filter((p) => p.group === group && trustworthy(probes[p.servers[0]]))
    .sort((a, b) => probes[a.servers[0]].rtt_ms - probes[b.servers[0]].rtt_ms);
}

/**
 * The suggestion for a role from a finished speed test.
 * Abroad: the two fastest international providers; where systemd-resolved can
 * encrypt, only those offering TLS (when any answered), then required TLS.
 * Iran: the fastest international provider (complete, unproxied answers) with
 * the fastest Iranian one as backup, so lookups keep working when
 * international links are cut; no TLS, since port 853 is often blocked.
 */
export function suggestDNS(
  role: ServerRole,
  presets: DNSPreset[],
  probes: Record<string, DNSProbe>,
  resolved: boolean,
): DNSSuggestion | undefined {
  const global = ranked(presets, probes, "global");
  if (role === "abroad") {
    const encrypted = resolved ? global.filter((p) => p.tls) : [];
    const [primary, backup] = encrypted.length ? encrypted : global;
    if (!primary) return undefined;
    const tls =
      resolved && primary.tls && (!backup || backup.tls) ? "strict" : "off";
    return { primary: primary.id, backup: backup?.id, tls };
  }
  const iran = ranked(presets, probes, "iran");
  const primary = global[0] ?? iran[0];
  const backup = global[0] ? iran[0] : iran[1];
  if (!primary) return undefined;
  return { primary: primary.id, backup: backup?.id, tls: "off" };
}

/**
 * Servers to apply, at most four. Alone, a provider gives its IPv4 servers
 * and then its IPv6 ones; with a backup each provider gives two (with IPv6,
 * one of each family) so a failure of either still leaves an answer.
 */
export function planServers(
  primary?: DNSPreset,
  backup?: DNSPreset,
  ipv6 = false,
): string[] {
  if (!primary) return [];
  const own = (p: DNSPreset) =>
    ipv6 && p.ipv6.length
      ? [p.servers[0], p.ipv6[0], p.servers[1], p.ipv6[1]].filter(Boolean)
      : p.servers;
  if (!backup || backup.id === primary.id)
    return [...primary.servers, ...(ipv6 ? primary.ipv6 : [])].slice(0, 4);
  return [...own(primary).slice(0, 2), ...own(backup).slice(0, 2)];
}

/** The certificate name of a server: typed (ADDRESS#NAME) or its preset's. */
export function tlsName(
  server: string,
  presets: DNSPreset[],
): string | undefined {
  const [address, name] = server.split("#");
  if (name) return name;
  return presets.find(
    (p) => p.tls && (p.servers.includes(address) || p.ipv6.includes(address)),
  )?.tls;
}

/** Minutes between lookups of a domain destination, as the engine counts. */
export function refreshMinutes(every: number, ttl = 0): number {
  if (every > 0) return every;
  if (ttl > 0) return Math.min(15, Math.max(1, Math.ceil(ttl / 60)));
  return 5;
}
