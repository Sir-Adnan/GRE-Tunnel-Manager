// Changing a tunnel on both of its servers: what the form starts with, what is
// wrong, what changes and the request the hub takes. Framework-free; unit-
// tested in tests/links.test.mjs.
import { normalTransport, transportLabel } from "../../reverse/engines.ts";
import {
  MTU_VERSION,
  atLeast,
  listeningPorts,
  portsTaken,
  tunnelId,
} from "../hub-model.ts";
import { isGRELink, linkFacts, missingSide, sidesOf } from "./link-model.ts";
import type { LinkSide, ServerLink } from "./link-model.ts";

export type LinkDraft = {
  name: string;
  /** GRE: the two ends' public addresses; reverse: the entrance's only. */
  address: string;
  exitAddress: string;
  mtu: string;
  kind: string;
  transport: string;
  protocol: string;
  control: string;
  public: string;
  serviceIP: string;
  servicePort: string;
};

export function linkDraft(link: ServerLink): LinkDraft {
  const f = linkFacts(link);
  return {
    name: link.name,
    address: f.address,
    exitAddress: f.exitAddress,
    mtu: String(f.mtu || 1430),
    kind: link.engine,
    transport: isGRELink(link)
      ? ""
      : normalTransport(link.engine, f.transport || "tcp"),
    protocol: f.protocol,
    control: f.control ? String(f.control) : "",
    public: f.public ? String(f.public) : "",
    serviceIP: f.targetIP,
    servicePort: String(f.targetPort),
  };
}

/** Both servers keep display names in this form (gtm_name in src/core.sh). */
export const nameValid = (name: string) =>
  /^[a-zA-Z0-9][a-zA-Z0-9_. -]{0,39}$/.test(name.trim());

const port = (value: string) => {
  const n = Number(value);
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : 0;
};
const sameFamily = (a: string, b: string) =>
  a.includes(":") === b.includes(":");

export type LinkProblem =
  "name" | "address" | "family" | "mtu" | "ports" | "portsEqual" | "service";

/** The first thing that keeps the change from starting. */
export function linkProblem(
  link: ServerLink,
  draft: LinkDraft,
): LinkProblem | undefined {
  const before = linkDraft(link);
  if (draft.name !== before.name && !nameValid(draft.name)) return "name";
  if (!draft.address.trim()) return "address";
  if (isGRELink(link)) {
    if (!draft.exitAddress.trim() || draft.address === draft.exitAddress)
      return "address";
    if (
      !sameFamily(draft.address, draft.exitAddress) ||
      !sameFamily(draft.address, before.address)
    )
      return "family";
    const mtu = Number(draft.mtu);
    if (!(mtu >= 1280 && mtu <= mtuLimit(draft))) return "mtu";
    return undefined;
  }
  if (!port(draft.control) || !port(draft.public)) return "ports";
  if (port(draft.control) === port(draft.public)) return "portsEqual";
  if (!draft.serviceIP.trim() || !port(draft.servicePort)) return "service";
  return undefined;
}

export const mtuLimit = (draft: Pick<LinkDraft, "address">) =>
  draft.address.includes(":") ? 1452 : 1472;

/** A new port that something else on the entrance already listens on. */
export function takenLinkPort(link: ServerLink, draft: LinkDraft) {
  if (isGRELink(link)) return undefined;
  const before = linkDraft(link);
  const used = listeningPorts(link.entrance.node);
  return [draft.public, draft.control]
    .filter((p) => p !== before.public && p !== before.control)
    .map(port)
    .find((p) => p > 0 && portsTaken(used, p, 1));
}

export type LinkEditChange = {
  key: string;
  from: string;
  to: string;
  shared: boolean;
};

/** What the edit changes, in the form's order. */
export function linkChanges(
  link: ServerLink,
  draft: LinkDraft,
  word: (key: string) => string,
): LinkEditChange[] {
  const before = linkDraft(link);
  const gre = isGRELink(link);
  const label = (d: LinkDraft) => transportLabel(d.kind, d.transport);
  const service = (d: LinkDraft) =>
    `${d.serviceIP.includes(":") ? `[${d.serviceIP}]` : d.serviceIP}:${d.servicePort}`;
  const rows: [string, string, string][] = gre
    ? [
        ["connectAddress", before.address, draft.address],
        ["linkExitAddress", before.exitAddress, draft.exitAddress],
        ["mtu", before.mtu, draft.mtu],
      ]
    : [
        ["reverseEngine", before.kind, draft.kind],
        ["transport", label(before), label(draft)],
        ["protocol", word(before.protocol), word(draft.protocol)],
        ["connectAddress", before.address, draft.address],
        ["pairPublicPort", before.public, draft.public],
        ["pairControlPort", before.control, draft.control],
        ["pairService", service(before), service(draft)],
      ];
  return rows
    .filter(([, from, to]) => from !== to)
    .map(([key, from, to]) => ({
      key,
      from: from || "—",
      to: to.trim(),
      shared: false,
    }));
}

const end = (side: LinkSide, address: string) => ({
  node: {
    id: side.node.id,
    revision: side.node.local ? "" : side.node.revision,
    address: address.trim(),
  },
  service: side.service,
  ...(side.end ? {} : { missing: true }),
});

/** On, off or delete on both servers. */
export const linkAction = (
  id: string,
  link: ServerLink,
  action: "on" | "off" | "delete",
) => ({
  id,
  action,
  name: link.name,
  entrance: end(link.entrance, ""),
  exit: end(link.exit, ""),
});

/** The edit as the hub takes it; only the name when nothing else changed. */
export function linkUpdate(id: string, link: ServerLink, draft: LinkDraft) {
  const gre = isGRELink(link);
  const base = {
    id,
    action: "update",
    name: draft.name.trim(),
    entrance: end(link.entrance, draft.address),
    // A reverse exit dials the entrance; its own address is not used.
    exit: end(link.exit, gre ? draft.exitAddress : ""),
  };
  if (!missingSide(link) && !linkChanges(link, draft, (k) => k).length)
    return base;
  if (gre) return { ...base, kind: "gre", mtu: Number(draft.mtu) };
  return {
    ...base,
    kind: draft.kind,
    transport: normalTransport(draft.kind, draft.transport),
    protocol: draft.protocol,
    control_port: port(draft.control),
    public_port: port(draft.public),
    local_ip: draft.serviceIP.trim(),
    local_port: port(draft.servicePort),
  };
}

/**
 * Agents before 1.8.1 change nothing but the MTU: such an edit goes its own
 * way. Undefined when the edit is about more, or an Agent is too old for it.
 */
export function mtuOnly(id: string, link: ServerLink, draft: LinkDraft) {
  const changes = linkChanges(link, draft, (k) => k);
  const old = sidesOf(link).map((s) => s.end?.mtu ?? 0);
  if (
    !isGRELink(link) ||
    draft.name !== link.name ||
    changes.some((c) => c.key !== "mtu") ||
    old.some((mtu) => !mtu || mtu > 1472) ||
    sidesOf(link).some(
      (s) => !s.node.local && !atLeast(s.node.version, MTU_VERSION),
    )
  )
    return undefined;
  return {
    id,
    entrance: end(link.entrance, draft.address).node,
    exit: end(link.exit, draft.exitAddress).node,
    gre_id: tunnelId({ id: link.entrance.service }),
    mtu: Number(draft.mtu),
    entrance_old: old[0],
    exit_old: old[1],
  };
}

/**
 * A missing GRE end is made with the usual inner network and without options,
 * so it only fits an end that has none of its own.
 */
export function canComplete(link: ServerLink) {
  const have = sidesOf(link).find((s) => s.end)?.end;
  if (!isGRELink(link) || !have) return true;
  const standard = `10.0.${tunnelId({ id: link.entrance.service })}.0`;
  return (!have.inner || have.inner === standard) && !have.fou_port;
}
