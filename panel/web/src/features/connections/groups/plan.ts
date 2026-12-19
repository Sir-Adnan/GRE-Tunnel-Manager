import type { Connection, Target, DrainWindow } from "../../../lib/api.ts";
import { addressKey } from "../form/affinity.ts";
import { blocker } from "../form/checks.ts";

export type Draft = {
  previous: string;
  name: string;
  members: string[];
  targets: Target[];
  window?: DrainWindow;
  mode: "group" | "template" | "cancel" | "dissolve";
};
export function groups(rows: Connection[]) {
  const byName = new Map<string, Connection[]>();
  for (const row of rows) {
    const name = row.destination_group;
    if (!name) continue;
    const list = byName.get(name) ?? [];
    list.push(row);
    byName.set(name, list);
  }
  return byName;
}

export function initial(
  rows: Connection[],
  previous = "",
  mode: Draft["mode"] = "group",
): Draft {
  const linked = previous
    ? rows.filter((c) => c.destination_group === previous)
    : [];
  const source =
    linked[0] ??
    rows.find((c) => !c.destination_group && c.targets.length > 1) ??
    rows.find((c) => !c.destination_group) ??
    rows[0];
  return {
    previous,
    name: mode === "dissolve" ? "" : previous,
    mode,
    members:
      mode === "dissolve"
        ? []
        : linked.length
          ? linked.map((c) => c.id)
          : source && !source.destination_group
            ? [source.id]
            : [],
    targets:
      mode === "dissolve"
        ? []
        : (source?.targets.map((t) => ({ ...t, port_last: undefined })) ?? []),
  };
}
export function impact(rows: Connection[], d: Draft) {
  const members = new Set(d.members);
  return rows
    .filter(
      (c) =>
        members.has(c.id) || (d.previous && c.destination_group === d.previous),
    )
    .map((before) => {
      const linked = members.has(before.id);
      const targets = before.drain_window
        ? before.targets.map((v, i) =>
            i === before.drain_window?.index
              ? { ...v, maintenance: undefined }
              : v,
          )
        : linked
          ? d.targets
          : before.targets;
      const after: Connection = {
        ...before,
        targets,
        destination_group: linked ? d.name || undefined : undefined,
        drain_window: linked ? d.window : undefined,
        strategy:
          linked && before.strategy === "single" ? "stable" : before.strategy,
      };
      return { before, after, linked };
    });
}

export function problem(rows: Connection[], d: Draft, now: number) {
  if (
    d.mode === "group" &&
    (!/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,31}$/.test(d.name) ||
      (d.previous !== d.name &&
        rows.some((c) => c.destination_group === d.name)))
  )
    return "dgNameHint";
  const affected = impact(rows, d);
  if (!affected.length || affected.length > 128) return "dgChoose";
  if (d.mode === "dissolve" || d.mode === "cancel") return "";
  if (!d.members.length) return "dgChoose";
  if (d.targets.length < 2 || d.targets.length > 32) return "dgLimits";
  const seen = new Set<string>();
  for (const t of d.targets) {
    const key = addressKey(t.ip);
    if (
      !key ||
      !Number.isInteger(t.port) ||
      t.port < 1 ||
      t.port > 65535 ||
      !Number.isInteger(t.weight) ||
      t.weight < 1 ||
      t.weight > 256 ||
      seen.has(key + "/" + t.port)
    )
      return "dgEndpoint";
    seen.add(key + "/" + t.port);
  }
  const w = d.window;
  if (
    w &&
    (!Number.isFinite(w.start) ||
      !Number.isFinite(w.end) ||
      w.start <= now ||
      w.start > now + 365 * 86400 ||
      w.end - w.start < 60 ||
      w.end - w.start > 604800 ||
      !d.targets[w.index] ||
      d.targets[w.index].maintenance ||
      d.targets.filter((t) => !t.maintenance).length < 2)
  )
    return "dgBadTime";
  for (const { after, linked } of affected) {
    if (linked) {
      const error = blocker(after);
      if (error) return error.message;
    }
  }
  return "";
}

export function operation(rows: Connection[], draft: Draft, safe: number) {
  const { previous, name, members, targets, window } = draft;
  return {
    action: "group-apply",
    selected: impact(rows, draft).map(({ before }) => ({
      id: before.id,
      revision: before.revision,
    })),
    group: { previous, name, members, targets, window },
    safe_minutes: safe,
  };
}
export function wallTime(epoch: number) {
  if (!Number.isFinite(epoch)) return "";
  const date = new Date(epoch * 1000);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000)
    .toISOString()
    .slice(0, 16);
}
export function bulk(
  targets: Target[],
  action: "equal" | "port" | "reserve",
  port = 0,
) {
  return targets.map((v, i) =>
    action === "equal"
      ? { ...v, weight: 1 }
      : action === "reserve"
        ? { ...v, backup: i === targets.length - 1 || undefined }
        : { ...v, port, port_last: undefined },
  );
}
