import { textFilter } from "../../../lib/search-text.ts";
// The tunnels between this panel's servers, as both of their inventories tell
// it: one row per tunnel, whoever has the panel and however it was made.
// Framework-free (relative imports only); unit-tested in tests/links.test.mjs.
import type { Resource } from "../../../lib/api.ts";
import type { Tone } from "../../../lib/connection-tone.ts";
import type { HealthOwner } from "../../operations/types.ts";
import { holdsPublicPort, transportLabel } from "../../reverse/engines.ts";
import {
  addressGone,
  isOff,
  tunnelTone,
  type TunnelEnd,
} from "../../tunnels/model.ts";
import { atLeast, operable, tunnelId } from "../hub-model.ts";
import { pairAddress } from "../pair-address.ts";
import type { Node, ProbeTunnel } from "../types.ts";

/** First Agent release that changes an existing tunnel on both ends (control.LinkVersion). */
export const LINK_VERSION = "1.8.1";

export type LinkSide = {
  node: Node;
  /** This server's end; absent when only the other server has the tunnel. */
  end?: Resource;
  /** What the end is called on this server, also when it is missing. */
  service: string;
};
export type ServerLink = {
  id: string;
  engine: string;
  name: string;
  /** The server users connect to (GRE role iran, reverse role entrance). */
  entrance: LinkSide;
  exit: LinkSide;
};

export const isGRELink = (link: Pick<ServerLink, "engine">) =>
  link.engine === "gre";
export const sidesOf = (link: ServerLink) => [link.entrance, link.exit];
/** The server whose end of the tunnel does not exist. */
export const missingSide = (link: ServerLink) =>
  sidesOf(link).find((side) => !side.end);
/** This panel's own end, whose health, speed and usage it measures itself. */
export const localEnd = (link: ServerLink) =>
  sidesOf(link).find((side) => side.node.local)?.end;

const serverAddresses = (node: Node) => {
  const host = node.inventory?.host;
  return [
    ...(host?.addresses ?? []),
    ...(host?.public_ip ? [host.public_ip] : []),
  ];
};
const resources = (node: Node) => node.inventory?.resources ?? [];

/** The reverse instance on the other server: the same name, the other role. */
export function counterpart(id: string) {
  const [, engine, role, name] =
    id.match(/^gtm-([a-z]+)-(entrance|destination)-(.+)$/) ?? [];
  return name
    ? `gtm-${engine}-${role === "entrance" ? "destination" : "entrance"}-${name}`
    : id;
}

/** A display name someone gave, or the tunnel's own name. */
function linkName(entrance?: Resource, exit?: Resource) {
  const given = [entrance, exit].find(
    (r) => r && r.name !== `GRE ${tunnelId(r)}` && !r.id.endsWith(`-${r.name}`),
  );
  return (given ?? entrance ?? exit)!.name;
}

/**
 * Every tunnel with at least one end on a joined server and both servers
 * known here. A tunnel that only one of them has is listed too: something is
 * missing there. Tunnels to servers outside this panel are not.
 */
export function serverLinks(nodes: readonly Node[]): ServerLink[] {
  const joined = nodes.filter((n) => n.status !== "revoked" && n.inventory);
  const byAddress = (address?: string, except?: Node) =>
    address
      ? joined.find((n) => n !== except && serverAddresses(n).includes(address))
      : undefined;
  const links = new Map<string, ServerLink>();
  const add = (
    here: Node,
    r: Resource,
    far: Node,
    end: Resource | undefined,
  ) => {
    const first = ["iran", "entrance"].includes(r.role);
    const mine = { node: here, end: r, service: r.id };
    const theirs = {
      node: far,
      end,
      service: r.engine === "gre" ? r.id : counterpart(r.id),
    };
    const [entrance, exit] = first ? [mine, theirs] : [theirs, mine];
    const id = `${entrance.node.id}.${exit.node.id}.${entrance.service}`;
    if (links.get(id)?.entrance.end && links.get(id)?.exit.end) return;
    links.set(id, {
      id,
      engine: r.engine,
      name: linkName(entrance.end, exit.end),
      entrance,
      exit,
    });
  };
  for (const node of joined)
    for (const r of resources(node)) {
      if (r.engine === "gre") {
        const far = byAddress(r.remote, node);
        if (!far) continue;
        // Two ends of one tunnel share its ID and take opposite roles.
        const end = resources(far).find(
          (x) => x.id === r.id && x.role !== r.role && pointsTo(x, node, r),
        );
        add(node, r, far, end);
      } else if (r.role === "entrance" || r.role === "destination") {
        const wanted = counterpart(r.id);
        const at = byAddress(r.remote, node);
        const ends = joined.filter(
          (n) =>
            n !== node &&
            (!at || n === at) &&
            resources(n).some((x) => x.id === wanted && dials(x, n, r, node)),
        );
        // A name that several servers use says nothing about who is meant.
        const far = ends.length === 1 ? ends[0] : ends.length ? undefined : at;
        if (far)
          add(
            node,
            r,
            far,
            resources(far).find((x) => x.id === wanted),
          );
      }
    }
  return [...links.values()];
}

/** The far GRE end leads back to this server, as far as either side knows. */
function pointsTo(end: Resource, here: Node, mine: Resource) {
  return (
    !end.remote ||
    end.remote === mine.bind ||
    serverAddresses(here).includes(end.remote)
  );
}

/** Whichever of the two ends is the destination, it dials the other server. */
function dials(end: Resource, far: Node, mine: Resource, here: Node) {
  const [exit, entrance] =
    mine.role === "destination" ? [mine, far] : [end, here];
  const own = mine.role === "destination" ? end : mine;
  return (
    !exit.remote ||
    exit.remote === own.bind ||
    serverAddresses(entrance).includes(exit.remote)
  );
}

export type LinkNote = {
  key:
    | "linkMissing"
    | "linkOneOff"
    | "linkMtuDiffers"
    | "linkAddressGone"
    | "linkServerOffline"
    | "tunnelNoBoot";
  value?: string;
  tone?: "warn";
};

const probeOf = (side: LinkSide): ProbeTunnel | undefined =>
  side.node.status === "online"
    ? side.node.probes?.report.tunnels.find((x) => x.id === side.service)
    : undefined;

/** The answer time through the tunnel, as the servers' own checks measured it. */
export function linkProbe(link: ServerLink): ProbeTunnel | undefined {
  return [probeOf(link.exit), probeOf(link.entrance)].find(Boolean);
}

export const offlineSide = (link: ServerLink) =>
  sidesOf(link).find((side) => side.node.status !== "online");

/** What needs attention about a link, the most telling first. */
export function linkNotes(link: ServerLink): LinkNote[] {
  const notes: LinkNote[] = [];
  const missing = missingSide(link);
  const ends = sidesOf(link).flatMap((s) => (s.end ? [s.end] : []));
  if (missing)
    notes.push({ key: "linkMissing", value: missing.node.name, tone: "warn" });
  const off = sidesOf(link).filter((s) => s.end && isOff(s.end));
  if (off.length === 1 && !missing)
    notes.push({ key: "linkOneOff", value: off[0].node.name, tone: "warn" });
  const away = offlineSide(link);
  if (away)
    notes.push({
      key: "linkServerOffline",
      value: away.node.name,
      tone: "warn",
    });
  const gone = sidesOf(link).find(
    (s) => s.end && addressGone(s.end, s.node.inventory?.host.addresses ?? []),
  );
  if (gone)
    notes.push({
      key: "linkAddressGone",
      value: gone.end!.bind,
      tone: "warn",
    });
  const [a, b] = ends.map((r) => r.mtu);
  if (ends.length === 2 && a && b && a !== b)
    notes.push({ key: "linkMtuDiffers", value: `${a} / ${b}`, tone: "warn" });
  if (ends.some((r) => r.status === "active" && r.boot === "disabled"))
    notes.push({ key: "tunnelNoBoot", tone: "warn" });
  return notes;
}

/** On while any of its ends runs or is meant to. */
export const linkOn = (link: ServerLink) =>
  sidesOf(link).some((s) => s.end && !isOff(s.end));

/** A link's state: the worse of its two ends, then what the checks say. */
export function linkTone(link: ServerLink, owner?: HealthOwner): Tone {
  const tones = sidesOf(link).flatMap((s) =>
    s.end ? [tunnelTone(s.end, s.node.local ? owner : undefined)] : [],
  );
  if (tones.every((x) => x === "off")) return "off";
  if (tones.includes("problem")) return "problem";
  const probe = linkProbe(link);
  if (probe && !probe.ok && !missingSide(link)) return "problem";
  if (tones.includes("pending")) return "pending";
  return tones.includes("warn") ||
    tones.includes("off") ||
    linkNotes(link).length
    ? "warn"
    : "ok";
}

/** What both ends together know of a reverse tunnel; GRE keeps its own facts. */
export function linkFacts(link: ServerLink) {
  const { entrance, exit } = link;
  const [a, b] = [entrance.end, exit.end];
  // FRP's entrance takes any port its destination asks for.
  const asks = link.engine === "frp";
  const target = a?.target ?? b?.target;
  const split = target?.lastIndexOf(":") ?? -1;
  return {
    transport: a?.transport ?? b?.transport ?? "",
    control: a?.control ?? b?.control ?? 0,
    public: (asks ? (b?.public ?? a?.port) : (a?.port ?? b?.public)) ?? 0,
    protocol: (asks ? (b?.protocol ?? a?.protocol) : a?.protocol) ?? "tcp",
    /** The entrance's address, which the exit dials. */
    address: a?.bind ?? b?.remote ?? pairAddress(entrance.node.inventory?.host),
    target,
    targetIP:
      split > 0 ? target!.slice(0, split).replace(/^\[|\]$/g, "") : "127.0.0.1",
    targetPort: split > 0 ? Number(target!.slice(split + 1)) : 443,
    mtu: a?.mtu ?? b?.mtu ?? 0,
    exitAddress: b?.bind ?? a?.remote ?? pairAddress(exit.node.inventory?.host),
  };
}

/** The engine's own note: a GRE tunnel's number and MTU, or the transport. */
export function linkKind(link: ServerLink, word: (key: string) => string) {
  const facts = linkFacts(link);
  if (!isGRELink(link))
    return facts.transport ? transportLabel(link.engine, facts.transport) : "";
  const id = tunnelId({ id: link.entrance.service });
  return `${word("tunnelNumber")} ${id}${facts.mtu ? ` · MTU ${facts.mtu}` : ""}`;
}

/** The port users reach on the entrance, where the engine tells it. */
export const usersPort = (link: ServerLink) =>
  !isGRELink(link) &&
  linkFacts(link).public &&
  (link.entrance.end || holdsPublicPort(link.engine, "destination"))
    ? linkFacts(link).public
    : undefined;

/** Both ends as a route line takes them: the server first, then its address. */
export function linkEnds(link: ServerLink): { from: TunnelEnd; to: TunnelEnd } {
  const facts = linkFacts(link);
  const users = usersPort(link);
  const stop = (side: LinkSide, place: string, detail?: string): TunnelEnd => ({
    icon: side.node.local ? "here" : "far",
    main: side.node.name,
    words: true,
    place,
    detail,
  });
  return {
    from: stop(
      link.entrance,
      facts.address,
      users ? `:${users}` : link.exit.end?.peer,
    ),
    to: stop(
      link.exit,
      facts.exitAddress,
      isGRELink(link)
        ? link.entrance.end?.peer
        : facts.target && `:${facts.targetPort}`,
    ),
  };
}

export type LinkBlock = {
  code: "offline" | "readOnly" | "outdated";
  server: string;
};

/** Why a link cannot be changed from here now, if so. */
export function linkBlock(link: ServerLink): LinkBlock | undefined {
  for (const { node } of sidesOf(link)) {
    if (node.status !== "online") return { code: "offline", server: node.name };
    if (!operable(node)) return { code: "readOnly", server: node.name };
    if (!node.local && !atLeast(node.version, LINK_VERSION))
      return { code: "outdated", server: node.name };
  }
  return undefined;
}

/** Why both ends cannot be changed from here, in words. */
export function blockText(
  block: LinkBlock | undefined,
  t: (key: string) => string,
) {
  return block && t(`linkBlock_${block.code}`).replace("{v}", block.server);
}

export const linkStates = ["all", "ok", "problem", "off"] as const;
export type LinkState = (typeof linkStates)[number];
const group: Record<Tone, LinkState> = {
  ok: "ok",
  warn: "problem",
  problem: "problem",
  pending: "problem",
  off: "off",
};
export const linkSorts = ["server", "name", "status"] as const;
export type LinkSort = (typeof linkSorts)[number];

export type LinkRow = {
  link: ServerLink;
  tone: Tone;
  notes: LinkNote[];
  owner?: HealthOwner;
};

/** The rows the list shows. */
export function listLinks(
  rows: readonly LinkRow[],
  {
    query = "",
    state = "all",
    engine = "all",
    server = "all",
    sort = "server",
    locale = "en",
  }: {
    query?: string;
    state?: string;
    engine?: string;
    server?: string;
    sort?: string;
    locale?: string;
  },
): LinkRow[] {
  const match = textFilter(query);
  const found = rows.filter(({ link, tone }) => {
    const facts = linkFacts(link);
    return (
      (!linkStates.includes(state as LinkState) ||
        state === "all" ||
        group[tone] === state) &&
      (engine === "all" || link.engine === engine) &&
      (server === "all" || sidesOf(link).some((s) => s.node.id === server)) &&
      (!query ||
        match(
          [
            link.name,
            link.engine,
            facts.transport,
            facts.public,
            facts.address,
            facts.exitAddress,
            ...sidesOf(link).flatMap((s) => [s.node.name, s.service]),
          ].join(" "),
        ))
    );
  });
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
  const byServer = (a: LinkRow, b: LinkRow) =>
    compare(a.link.entrance.node.name, b.link.entrance.node.name) ||
    compare(a.link.exit.node.name, b.link.exit.node.name) ||
    compare(a.link.name, b.link.name);
  return found.sort((a, b) =>
    sort === "name"
      ? compare(a.link.name, b.link.name)
      : sort === "status"
        ? rank[a.tone] - rank[b.tone] || byServer(a, b)
        : byServer(a, b),
  );
}

/** Servers ready for a tunnel that have none yet with another joined server. */
export function freeServers(
  nodes: readonly Node[],
  links: readonly ServerLink[],
): Node[] {
  const linked = new Set(
    links.flatMap((link) => sidesOf(link).map((s) => s.node.id)),
  );
  return nodes.filter((n) => !n.local && operable(n) && !linked.has(n.id));
}
