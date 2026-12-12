// How Health and Traffic lists are split: by kind (forwards, GRE tunnels,
// reverse tunnels) or by route (each GRE tunnel with the forwards on it).
// On Connections "route" groups by exit server (lib/exit-groups.ts).
// The choice is kept per list in this browser.
import { useState } from "react";

export type GroupView = "kind" | "route";
type GroupList = "health" | "traffic" | "connections";

const storageKey = "gtm.group-view.v1";

function stored(list: GroupList): GroupView {
  try {
    const saved: unknown = JSON.parse(
      globalThis.localStorage?.getItem(storageKey) || "{}",
    );
    return (saved as Record<string, unknown>)?.[list] === "route"
      ? "route"
      : "kind";
  } catch {
    return "kind";
  }
}

export function useGroupView(list: GroupList) {
  const [view, setView] = useState<GroupView>(() => stored(list));
  const choose = (next: GroupView) => {
    setView(next);
    try {
      const saved: unknown = JSON.parse(
        globalThis.localStorage?.getItem(storageKey) || "{}",
      );
      globalThis.localStorage?.setItem(
        storageKey,
        JSON.stringify({ ...(saved as object), [list]: next }),
      );
    } catch {
      /* blocked storage: the choice lasts for this page only */
    }
  };
  return [view, choose] as const;
}
