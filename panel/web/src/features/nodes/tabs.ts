// Where the Servers page opens. Framework-free; unit-tested in
// tests/links.test.mjs.
import { guessEntrance } from "./hub-model.ts";
import type { Node } from "./types.ts";

export type NodesTab = "servers" | "links" | "lab";

/** The Hub and "Connect two servers" became one list; their links still work. */
export function nodesTab(value: string | null): NodesTab {
  if (value === "lab") return "lab";
  return value === "links" || value === "hub" || value === "pairs"
    ? "links"
    : "servers";
}

/**
 * The new-tunnel form for one chosen server: the usual entrance with it as the
 * exit, or the form's own proposal when it is the entrance itself.
 */
export function openTunnel(node: Node, nodes: Node[]) {
  const entrance = guessEntrance(nodes);
  return entrance && entrance.id !== node.id
    ? { kind: "new" as const, entrance: entrance.id, exits: [node.id] }
    : { kind: "new" as const, entrance: node.id };
}
