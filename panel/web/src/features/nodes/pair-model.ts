// What the two-server form knows: which methods a pair of servers can run,
// what each server still needs and the request the hub takes. Framework-free
// (relative imports only), so node tests import it directly.
import {
  REVERSE_ENGINE_ORDER,
  normalTransport,
  transportsOf,
} from "../reverse/engines.ts";
import { atLeast } from "./hub-model.ts";
import type { Node } from "./types";

/** First Agent release that pairs Backhaul, GOST and rathole (control.ReversePairVersion). */
export const REVERSE_PAIR_VERSION = "1.8.0";

export type PairKind = "gre" | (typeof REVERSE_ENGINE_ORDER)[number];
export const PAIR_KINDS: PairKind[] = ["gre", ...REVERSE_ENGINE_ORDER];

/** Remote servers whose Agent is too old for this method (FRP and GRE work with every Agent). */
export function outdatedFor(
  kind: string,
  servers: (Node | undefined)[],
): Node[] {
  if (kind === "gre" || kind === "frp") return [];
  return servers.filter(
    (n): n is Node =>
      !!n && !n.local && !atLeast(n.version, REVERSE_PAIR_VERSION),
  );
}

/** Servers that do not have the engine yet; the hub installs it there. */
export function missingOn(kind: string, servers: (Node | undefined)[]): Node[] {
  if (kind === "gre") return [];
  return servers.filter(
    (n): n is Node =>
      !!n &&
      !(n.inventory?.components ?? []).some(
        (c) => c.id === kind && c.installed,
      ),
  );
}

type PresetLike = { id: string; engine: string; transport?: string };

/** Presets of the engine whose transport a paired setup can make. */
export function pairPresets<P extends PresetLike>(
  presets: P[],
  engine: string,
): P[] {
  const allowed = new Set(transportsOf(engine, true).map((t) => t.value));
  return presets.filter(
    (p) =>
      p.engine === engine &&
      allowed.has(normalTransport(engine, p.transport ?? "")),
  );
}

export type PairDraft = {
  id: string;
  name: string;
  kind: PairKind;
  entrance: { id: string; revision: string; address: string };
  destination: { id: string; revision: string; address: string };
  greID: number;
  mtu: number;
  transport: string;
  protocol: string;
  controlPort: number;
  publicPort: number;
  localIP: string;
  localPort: number;
};

/** The hub request: GRE settings or reverse settings, never both. */
export function pairRequest(d: PairDraft) {
  const base = {
    id: d.id,
    name: d.name.trim(),
    kind: d.kind,
    entrance: { ...d.entrance, address: d.entrance.address.trim() },
    destination: {
      ...d.destination,
      // A reverse destination dials the entrance; its own address is not used.
      address: d.kind === "gre" ? d.destination.address.trim() : "",
    },
  };
  if (d.kind === "gre") return { ...base, gre_id: d.greID, mtu: d.mtu };
  return {
    ...base,
    control_port: d.controlPort,
    public_port: d.publicPort,
    local_ip: d.localIP.trim(),
    local_port: d.localPort,
    protocol: d.protocol,
    transport: normalTransport(d.kind, d.transport),
  };
}
