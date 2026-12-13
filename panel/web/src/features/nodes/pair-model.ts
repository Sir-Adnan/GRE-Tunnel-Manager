// What the two-server form knows: which methods a pair of servers can run,
// and what each server still needs. Framework-free (relative imports only),
// so node tests import it directly.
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
