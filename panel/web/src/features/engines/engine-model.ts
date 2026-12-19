import type { Inventory, Component } from "../../lib/api.ts";

export type Release = {
  id: string;
  installed: string;
  package?: string;
  peer_version?: string;
  version: string;
  supported: string;
  official?: string;
  lts?: string;
  checked: number;
  url: string;
  revision: string;
  source: string;
  error?: string;
  update: boolean;
  native?: string;
  build?: string;
  units?: { id: string; cpu_ns?: number; memory?: number; restarts?: number }[];
  history?: { previous: string; revision: string; updated: number };
};
export type EngineUse = {
  id: string;
  name: string;
  active: boolean;
  ports: string;
  unit: string;
  targets: number;
};
export function uses(inventory: Inventory, id: string): EngineUse[] {
  const forwards = inventory.connections
    .filter((c) => c.engine === id)
    .map((c) => ({
      id: c.id,
      name: c.name || c.id,
      active: c.enabled && ["active", "configured"].includes(c.status ?? ""),
      ports: c.ports,
      unit: "gtm-" + c.id,
      targets: (c.resolved ?? c.targets).length,
    }));
  const reverse = inventory.resources
    .filter(
      (r) =>
        r.engine === id ||
        (id === "haproxy" &&
          r.engine === "frp" &&
          r.role === "entrance" &&
          r.transport === "wss"),
    )
    .map((r) => ({
      id: r.id,
      name: r.name || r.id,
      active: r.status === "active",
      ports: String(r.port || r.control || "—"),
      unit: r.id,
      targets: 0,
    }));
  return [...forwards, ...reverse];
}
function newer(candidate: string, installed: string) {
  const a = candidate.split(".").map(Number),
    b = installed.split(/[-+~]/)[0].split(".").map(Number);
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] > b[i];
  }
  return false;
}
export function releaseState(c: Component, r?: Release) {
  if (!r) return "";
  if (
    c.version !== (r.installed || undefined) ||
    c.peer_version !== (r.peer_version || undefined)
  )
    return "engStale";
  if (!c.installed) return r.official ? "engAvailable" : "engUnknown";
  if (r.update) return "engUpdate";
  if (r.error || !c.version || !r.official) return "engUnknown";
  if (c.compatibility === "mismatch" || c.compatibility === "unsupported")
    return "engReview";
  if (newer(r.official, c.version))
    return r.source === "distribution" ? "engRepo" : "engPending";
  if (r.source === "upstream" && c.version !== r.supported) return "engReview";
  return "engCurrent";
}

export function needsReview(c: Component, links: EngineUse[], r?: Release) {
  if (links.some((link) => link.active) && !c.installed) return true;
  if (
    c.installed &&
    ["unsupported", "unknown", "mismatch", "unverified"].includes(
      c.compatibility ?? "",
    )
  )
    return true;
  return [
    "engUnknown",
    "engUpdate",
    "engStale",
    "engPending",
    "engReview",
  ].includes(releaseState(c, r));
}
export function releaseNotes(r: Release) {
  if (
    r.source === "upstream" &&
    r.official &&
    /^\d+\.\d+\.\d+$/.test(r.official)
  )
    return r.url + "/tag/v" + r.official;
  if (r.id === "haproxy" && r.official)
    return (
      r.url +
      "download/" +
      r.official.split(".").slice(0, 2).join(".") +
      "/src/CHANGELOG"
    );
  if (["nftables", "iptables"].includes(r.id) && r.official)
    return r.url.replace(
      "downloads.html",
      "files/changes-" + r.id + "-" + r.official + ".txt",
    );
  return r.url;
}
