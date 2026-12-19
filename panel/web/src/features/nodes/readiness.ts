import { operable } from "./hub-model.ts";
import type { Listing } from "./types";

export const readinessHint = {
  controller: "quickController",
  invite: "quickConnectNoServer",
  offline: "quickOffline",
  permission: "quickPermission",
  unavailable: "quickUnavailable",
  loading: "loading",
} as const;

/** A missing report is not evidence that this server needs enrolling again. */
export function pairReadiness(list: Listing | null | undefined) {
  if (list === undefined) return "loading";
  if (list === null) return "unavailable";
  if (!list.enabled) return "controller";
  const present = list.nodes.filter((node) => node.status !== "revoked");
  if (!present.some((node) => !node.local)) return "invite";
  const online = present.filter((node) => node.status === "online");
  if (online.length < 2) return "offline";
  return online.filter(operable).length >= 2 ? "ready" : "permission";
}
