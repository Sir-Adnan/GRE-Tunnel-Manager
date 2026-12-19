import { searchText } from "../../../lib/search-text.ts";
import type { Connection } from "../../../lib/api.ts";
import type { HealthView, HealthTarget } from "../../operations/types.ts";

function address(t: HealthTarget) {
  const host = t.address || t.peer || t.owner;
  return t.port ? `${host.includes(":") ? `[${host}]` : host}:${t.port}` : host;
}

export function destinationReport(view: HealthView, connections: Connection[]) {
  const groups = new Map<
    string,
    { members: number; covered: number; up: number; total: number }
  >();
  const groupOf = new Map<string, string>();
  for (const c of connections) {
    const name = c.destination_group;
    if (!name) continue;
    groupOf.set(c.id, name);
    const group = groups.get(name) ?? {
      members: 0,
      covered: 0,
      up: 0,
      total: 0,
    };
    group.members++;
    groups.set(name, group);
  }
  // Cross-reference existing samples only. A responding port on the same
  // IP can suggest an ICMP policy but cannot certify another service.
  const tcp = new Map<string, { at: number; port: number }>();
  for (const owner of view.owners)
    for (const t of owner.targets) {
      if (
        !t.address ||
        !t.port ||
        t.kind !== "tcp" ||
        t.status !== "up" ||
        !t.checked ||
        t.via
      )
        continue;
      const at = Date.parse(t.checked);
      if (at > (tcp.get(t.address)?.at ?? 0))
        tcp.set(t.address, { at, port: t.port });
    }
  const rows = view.owners.flatMap((owner) => {
    const name = groupOf.get(owner.owner);
    const group = name ? groups.get(name) : undefined;
    const paths = owner.targets.filter((t) => t.kind !== "service");
    if (group && paths.some((t) => t.status !== "unknown")) group.covered++;
    return paths.map((target) => {
      const label = address(target);
      const peer =
        target.kind === "icmp" && target.status === "down" && target.address
          ? tcp.get(target.address)
          : undefined;
      const respondingPort =
        peer &&
        target.checked &&
        Math.abs(peer.at - Date.parse(target.checked)) <= 60000
          ? peer.port
          : undefined;
      const count = view.signals?.repeated?.[target.key]?.count ?? 0;
      const held = !!target.recovery?.held;
      const problem =
        count > 0 ||
        held ||
        target.status === "down" ||
        target.status === "degraded";
      if (group) {
        group.total++;
        if (target.status === "up") group.up++;
      }
      return {
        target,
        respondingPort,
        label,
        count,
        held,
        problem,
        group: name,
        search: searchText([owner.owner, owner.name, label, name].join(" ")),
      };
    });
  });
  rows.sort(
    (a, b) =>
      Number(b.problem) - Number(a.problem) ||
      b.count - a.count ||
      (b.target.loss_24h ?? -1) - (a.target.loss_24h ?? -1),
  );
  return { rows, groups };
}
