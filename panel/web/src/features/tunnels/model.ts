import { textFilter } from "../../lib/search-text.ts";
// What the tunnel lists say about a GRE or reverse tunnel: its state, its two
// ends, the filters and the order. Framework-free (relative imports only);
// unit-tested in tests/tunnels.test.mjs.
import type { Connection, Resource } from "../../lib/api.ts";
import type { Tone } from "../../lib/connection-tone.ts";
import type { HealthOwner } from "../operations/types.ts";
import type { Node } from "../nodes/types.ts";
import { dependents, greId } from "../gre/model.ts";
import { transportLabel } from "../reverse/engines.ts";

type Word = (key: string) => string;

export const isGRE = (r: Pick<Resource, "engine">) => r.engine === "gre";

/** A tunnel's state: its service, then what its checks say. */
export function tunnelTone(
  r: Resource,
  owner?: HealthOwner,
  /** This server's addresses, where they matter. */
  addresses: readonly string[] = [],
): Tone {
  if (r.status === "failed") return "problem";
  // Turned off on purpose, its failing checks are no news.
  if (isOff(r)) return "off";
  if (owner?.status === "down") return "problem";
  if (r.status !== "active") return "pending";
  return owner?.status === "degraded" || addressGone(r, addresses)
    ? "warn"
    : "ok";
}

/** Stopped on purpose: it runs neither now nor after a restart of the server. */
export const isOff = (r: Pick<Resource, "status" | "boot">) =>
  r.status !== "active" && r.status !== "failed" && r.boot === "disabled";

/** Runs now, or is meant to: what the switch shows. */
export const isOn = (r: Pick<Resource, "status" | "boot">) =>
  r.status === "active" || r.boot === "enabled";

/** Each address of the other servers of this panel, with the server's name. */
export function serverNames(nodes: readonly Node[] | undefined) {
  const names = new Map<string, string>();
  for (const node of nodes ?? [])
    if (!node.local && node.status !== "revoked")
      for (const address of [
        ...(node.inventory?.host.addresses ?? []),
        node.inventory?.host.public_ip,
      ])
        if (address) names.set(address, node.name);
  return names;
}

/** The far server's address: saved here, or as its live connection shows it. */
export function farAddress(r: Resource, owner?: HealthOwner) {
  return r.remote || owner?.targets.find((x) => x.kind === "link")?.peer;
}

/** One end of a tunnel as its route shows it. */
export type TunnelEnd = {
  /** port: users arrive here. */
  icon: "port" | "here" | "far";
  main: string;
  /** Words instead of an address or a port. */
  words?: boolean;
  protocol?: string;
  /** Whose end it is. */
  place: string;
  /** The inner address or the service behind this end. */
  detail?: string;
};

/** This end's address inside a GRE tunnel. */
export function innerHere(r: Pick<Resource, "inner" | "role">) {
  const m = r.inner?.match(/^(\d+\.\d+\.\d+\.)(\d+)$/);
  return m ? `${m[1]}${Number(m[2]) + (r.role === "iran" ? 2 : 1)}` : undefined;
}

/**
 * The two ends in the direction traffic takes: a GRE tunnel starts at this
 * server; a reverse tunnel starts at its entrance, wherever that is.
 */
export function tunnelEnds(
  r: Resource,
  {
    peer,
    names,
    word,
  }: {
    /** farAddress of this tunnel. */
    peer?: string;
    names: ReadonlyMap<string, string>;
    word: Word;
  },
): { from: TunnelEnd; to: TunnelEnd } {
  const here = word("tunnelHere");
  const there = (peer && names.get(peer)) || word("tunnelThere");
  if (isGRE(r))
    return {
      from: {
        icon: "here",
        main: r.bind || "?",
        place: here,
        detail: innerHere(r),
      },
      to: { icon: "far", main: r.remote || "?", place: there, detail: r.peer },
    };
  if (r.role === "entrance")
    return {
      from: {
        icon: "port",
        main: r.port ? String(r.port) : "?",
        protocol: r.protocol,
        place: here,
        detail: r.bind,
      },
      to: {
        icon: "far",
        ...(peer
          ? { main: peer, place: there }
          : {
              main: word("tunnelThere"),
              words: true,
              place: word(isOff(r) ? "toneOff" : "tunnelPeerUnknown"),
            }),
        detail: r.target,
      },
    };
  return {
    from: {
      icon: r.public ? "port" : "far",
      main: r.public ? String(r.public) : peer || "?",
      protocol: r.public ? r.protocol : undefined,
      place: there,
      detail: r.public ? peer : undefined,
    },
    to: r.target
      ? { icon: "here", main: r.target, place: here }
      : {
          icon: "here",
          main: here,
          words: true,
          place: word("tunnelTargetThere"),
        },
  };
}

/** The engine's own note: a GRE tunnel's number and MTU, a reverse tunnel's transport. */
export function tunnelKind(r: Resource, word: Word) {
  if (isGRE(r))
    return `${word("tunnelNumber")} ${greId(r)}${r.mtu ? ` · MTU ${r.mtu}` : ""}`;
  return r.transport ? transportLabel(r.engine, r.transport) : "";
}

export type TunnelNote = {
  key:
    | "tunnelNoBoot"
    | "tunnelAddressGone"
    | "greReturnRouteOn"
    | "greFouOn"
    | "tunnelRiders";
  value?: string;
  tone?: "warn";
};

/** Whether this end stands on an address the server does not have any more. */
export const addressGone = (r: Resource, addresses: readonly string[]) =>
  Boolean(
    r.bind &&
    addresses.length &&
    !addresses.includes(r.bind) &&
    !["0.0.0.0", "::"].includes(r.bind),
  );

/** Small facts under a tunnel's name; the ones that need attention come first. */
export function tunnelNotes(
  r: Resource,
  addresses: readonly string[],
  connections: Connection[],
): TunnelNote[] {
  const notes: TunnelNote[] = [];
  if (addressGone(r, addresses))
    notes.push({ key: "tunnelAddressGone", value: r.bind, tone: "warn" });
  if (r.status === "active" && r.boot === "disabled")
    notes.push({ key: "tunnelNoBoot", tone: "warn" });
  if (isGRE(r)) {
    if (r.fou_port) notes.push({ key: "greFouOn", value: String(r.fou_port) });
    if (r.return_route) notes.push({ key: "greReturnRouteOn" });
    const riders = dependents(r, connections).length;
    if (riders) notes.push({ key: "tunnelRiders", value: String(riders) });
  }
  return notes;
}

export const tunnelStates = ["all", "ok", "problem", "off"] as const;
export type TunnelState = (typeof tunnelStates)[number];
export const tunnelState = (value: string | null): TunnelState =>
  tunnelStates.includes(value as TunnelState) ? (value as TunnelState) : "all";

const group: Record<Tone, TunnelState> = {
  ok: "ok",
  warn: "problem",
  problem: "problem",
  pending: "problem",
  off: "off",
};

export const tunnelSorts = ["custom", "name", "status"] as const;
export type TunnelSort = (typeof tunnelSorts)[number];
export const tunnelSort = (value: string | null): TunnelSort =>
  tunnelSorts.includes(value as TunnelSort) ? (value as TunnelSort) : "custom";

export type TunnelRow = {
  resource: Resource;
  tone: Tone;
  owner?: HealthOwner;
  from: TunnelEnd;
  to: TunnelEnd;
};

/** The rows a list shows; a sort keeps the saved order within equal rows. */
export function listTunnels(
  rows: readonly TunnelRow[],
  {
    query = "",
    state = "all",
    engine = "all",
    sort = "custom",
    locale = "en",
  }: {
    query?: string;
    state?: TunnelState;
    engine?: string;
    sort?: TunnelSort;
    locale?: string;
  },
): TunnelRow[] {
  const match = textFilter(query);
  const found = rows.filter(
    ({ resource: r, tone, from, to }) =>
      (state === "all" || group[tone] === state) &&
      (engine === "all" || r.engine === engine) &&
      (!query ||
        match(
          [
            r.name,
            r.id,
            r.engine,
            r.transport,
            r.control,
            r.inner,
            ...[from, to].flatMap((end) => [end.main, end.place, end.detail]),
          ].join(" "),
        )),
  );
  if (sort === "custom") return found;
  const collator = new Intl.Collator(locale, {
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
      ? collator.compare(a.resource.name, b.resource.name)
      : rank[a.tone] - rank[b.tone],
  );
}

/**
 * The width both ends need, in rem, from the longest of the list; every row
 * takes the same, so the ends stand in columns (as routeColumns does for
 * connections).
 */
export function tunnelColumns(rows: readonly Pick<TunnelRow, "from" | "to">[]) {
  const words = (s: string) => s.length * (/[؀-ۿ]/.test(s) ? 0.42 : 0.44);
  const width = (end: TunnelEnd) =>
    Math.max(
      (end.words ? words(end.main) : end.main.length * 0.48) +
        (end.protocol ? (end.protocol === "both" ? 3.7 : 2.1) : 0),
      words(end.place) + (end.detail ? end.detail.length * 0.46 + 0.9 : 0),
    );
  const rem = (value: number) => `${Math.round(value * 100) / 100}rem`;
  return {
    "--route-from": rem(
      Math.min(Math.max(6, ...rows.map((x) => width(x.from))), 14),
    ),
    "--route-to": rem(
      Math.min(Math.max(6, ...rows.map((x) => width(x.to))), 18),
    ),
  };
}
