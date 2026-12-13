// Derives the overview's "needs attention" list from inventory, plus the health checks and firewall
// findings the page already loaded, so it needs no extra privileged call.
import { staleLocal } from "../features/addresses/model.ts";

/** systemd states that mean an enabled service is not doing its job. */
const problemStates = new Set(["failed", "inactive", "deactivating"]);

export type AttentionItem = {
  kind:
    | "connection"
    | "resource"
    | "engine"
    | "address"
    | "health"
    | "firewall"
    | "load"
    | "line";
  id: string;
  name: string;
  /** systemd state for services; the missing engine for "engine" items; "addressGone" for addresses;
   * a health status for failing checks; a message key for firewall findings and the server's line; the average percent for load. */
  detail: string;
};

type Inputs = {
  connections: {
    id: string;
    name: string;
    engine: string;
    enabled: boolean;
    status?: string;
    bind?: string;
  }[];
  resources: {
    id: string;
    name: string;
    engine?: string;
    status: string;
    configured: boolean;
    bind?: string;
  }[];
  components: { id: string; installed: boolean }[];
  /** When given, local addresses in use that the server no longer has are listed first. */
  host?: { addresses: string[] };
  /** Monitored paths whose checks fail (down) or partly fail (degraded). */
  failing?: { owner: string; name: string; status: string }[];
  /** What on the server itself has been busy for minutes (processor, memory, disk). */
  load?: { id: string; name: string; percent: number }[];
  /** The server's own line loses packets: its name and the message that says where. */
  line?: { name: string; key: string };
  /** Connections the firewall stops, with the message that says how. */
  blocked?: { id: string; name: string; key: string }[];
};

export function attentionItems({
  connections,
  resources,
  components,
  host,
  failing = [],
  load = [],
  line,
  blocked = [],
}: Inputs): AttentionItem[] {
  const items: AttentionItem[] = [];
  // An IP change breaks everything bound to the old address; fixing it first fixes the rest.
  if (host)
    for (const address of staleLocal({
      host,
      connections: connections.map((c) => ({ bind: c.bind ?? "" })),
      resources: resources.map((r) => ({
        engine: r.engine ?? "",
        bind: r.bind,
      })),
    }))
      items.push({
        kind: "address",
        id: address,
        name: address,
        detail: "addressGone",
      });
  for (const c of connections)
    if (c.enabled && c.status && problemStates.has(c.status))
      items.push({
        kind: "connection",
        id: c.id,
        name: c.name,
        detail: c.status,
      });
  for (const r of resources)
    if (r.configured && problemStates.has(r.status))
      items.push({
        kind: "resource",
        id: r.id,
        name: r.name,
        detail: r.status,
      });
  // A userspace engine that enabled connections rely on but that is not installed.
  const missing = new Set(
    components.filter((c) => !c.installed).map((c) => c.id),
  );
  for (const engine of new Set(
    connections.filter((c) => c.enabled).map((c) => c.engine),
  ))
    if (missing.has(engine))
      items.push({ kind: "engine", id: engine, name: engine, detail: engine });
  // One line per problem: a stopped service already explains its failed checks.
  const listed = () => new Set(items.map((item) => item.id));
  let known = listed();
  for (const b of blocked)
    if (!known.has(b.id))
      items.push({ kind: "firewall", id: b.id, name: b.name, detail: b.key });
  known = listed();
  for (const f of failing)
    if (!known.has(f.owner))
      items.push({
        kind: "health",
        id: f.owner,
        name: f.name,
        detail: f.status,
      });
  if (line)
    items.push({ kind: "line", id: "line", name: line.name, detail: line.key });
  for (const l of load)
    items.push({
      kind: "load",
      id: l.id,
      name: l.name,
      detail: String(Math.round(l.percent)),
    });
  return items;
}
