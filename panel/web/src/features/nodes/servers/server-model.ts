import { textFilter } from "../../../lib/search-text.ts";
// What the server list says about a server: its state, what needs attention,
// its load, the filters and the order. Framework-free (relative imports only);
// unit-tested in tests/servers.test.mjs.
import type { Tone } from "../../../lib/connection-tone.ts";
import { atLeast, operable } from "../hub-model.ts";
import { sidesOf, type ServerLink } from "../links/link-model.ts";
import type { Node } from "../types.ts";

export function serverTone(node: Pick<Node, "status">): Tone {
  switch (node.status) {
    case "online":
      return "ok";
    case "degraded":
      return "warn";
    case "offline":
      return "problem";
    case "revoked":
      return "off";
    default:
      return "pending";
  }
}

export type ServerNote = {
  key: "serverOld" | "serverReportsOnly" | "serverNoReport";
  value?: string;
  tone?: "warn";
};

/** What keeps a joined server from everything this panel can do with it. */
export function serverNotes(node: Node, release: string): ServerNote[] {
  if (node.local || node.status === "revoked" || node.status === "waiting")
    return [];
  const notes: ServerNote[] = [];
  if (node.version && !atLeast(node.version, release))
    notes.push({ key: "serverOld", value: node.version, tone: "warn" });
  if (node.status === "degraded")
    notes.push({ key: "serverNoReport", tone: "warn" });
  if (node.status === "online" && !operable(node))
    notes.push({ key: "serverReportsOnly" });
  return notes;
}

export type ServerLoad = {
  /** Percent. */
  cpu?: number;
  memory?: number;
  memoryUsed?: number;
  memoryTotal?: number;
  /** Tracked flows of this server's connections, in percent of the limit. */
  flows?: number;
};

/** The last reported load; the panel's own server tells its memory only. */
export function serverLoad(node: Node): ServerLoad {
  const probe = node.probes?.report.host;
  const host = node.inventory?.host;
  const total = probe?.memory_total || host?.memory_total;
  const free = probe?.memory_total
    ? probe.memory_available
    : host?.memory_available;
  const used = total && free !== undefined ? total - free : undefined;
  return {
    cpu: probe?.cpu_percent,
    memory: total && used !== undefined ? (100 * used) / total : undefined,
    memoryUsed: used,
    memoryTotal: total || undefined,
    flows:
      probe?.conntrack_count != null && probe.conntrack_max
        ? (100 * probe.conntrack_count) / probe.conntrack_max
        : undefined,
  };
}

export type ServerRow = {
  node: Node;
  tone: Tone;
  notes: ServerNote[];
  load: ServerLoad;
  address?: string;
  /** Tunnels to other servers of this panel. */
  links: ServerLink[];
};

export const linksOf = (node: Node, links: readonly ServerLink[]) =>
  links.filter((link) => sidesOf(link).some((s) => s.node.id === node.id));

export const serverStates = [
  "all",
  "online",
  "attention",
  "offline",
  "revoked",
] as const;
export type ServerState = (typeof serverStates)[number];
export const serverSorts = ["custom", "name", "status"] as const;
export type ServerSort = (typeof serverSorts)[number];

const matches: Record<ServerState, (row: ServerRow) => boolean> = {
  // A revoked identity is history: it shows only when asked for.
  all: ({ node }) => node.status !== "revoked",
  online: ({ node }) => node.status === "online",
  attention: ({ tone, notes }) =>
    ["warn", "problem", "pending"].includes(tone) ||
    notes.some((n) => n.tone === "warn"),
  offline: ({ node }) => ["offline", "waiting"].includes(node.status),
  revoked: ({ node }) => node.status === "revoked",
};

export function listServers(
  rows: readonly ServerRow[],
  {
    query = "",
    state = "all",
    sort = "custom",
    locale = "en",
  }: { query?: string; state?: string; sort?: string; locale?: string },
): ServerRow[] {
  const match = textFilter(query);
  const keep = matches[state as ServerState] ?? matches.all;
  const found = rows.filter(
    (row) =>
      keep(row) &&
      (!query ||
        match(
          [
            row.node.name,
            row.node.version,
            ...(row.node.inventory?.host.addresses ?? []),
            row.address,
          ].join(" "),
        )),
  );
  if (sort === "custom") return found;
  const { compare } = new Intl.Collator(locale, {
    numeric: true,
    sensitivity: "base",
  });
  const rank: Record<Tone, number> = {
    problem: 0,
    warn: 1,
    pending: 2,
    ok: 3,
    off: 4,
  };
  return found.sort((a, b) =>
    sort === "name"
      ? compare(a.node.name, b.node.name)
      : rank[a.tone] - rank[b.tone] || compare(a.node.name, b.node.name),
  );
}
