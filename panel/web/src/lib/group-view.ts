// How a list is split into sections, kept per list in this browser. Health:
// by kind (forwards, GRE tunnels, reverse tunnels) or by route (each GRE tunnel
// with the forwards on it). On Connections "route" groups by exit server
// (lib/exit-groups.ts). Traffic has more ways (features/traffic/usage-groups.ts).
import { useState } from "react";

export type GroupView = "kind" | "route";
type GroupList = "health" | "traffic" | "connections";

const storageKey = "gtm.group-view.v1";

function saved(): Record<string, unknown> {
  try {
    const value: unknown = JSON.parse(
      globalThis.localStorage?.getItem(storageKey) || "{}",
    );
    return value && typeof value === "object" ? { ...value } : {};
  } catch {
    return {};
  }
}

/** The list's grouping among `views`; the first one is the default. */
export function useListView<T extends string>(
  list: GroupList,
  views: readonly T[],
) {
  const [view, setView] = useState<T>(() => {
    const value = saved()[list] as T;
    return views.includes(value) ? value : views[0];
  });
  const choose = (next: T) => {
    setView(next);
    try {
      globalThis.localStorage?.setItem(
        storageKey,
        JSON.stringify({ ...saved(), [list]: next }),
      );
    } catch {
      /* blocked storage: the choice lasts for this page only */
    }
  };
  return [view, choose] as const;
}

const views: readonly GroupView[] = ["kind", "route"];
export const useGroupView = (list: "health" | "connections") =>
  useListView<GroupView>(list, views);
