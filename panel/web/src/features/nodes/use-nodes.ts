import { useCallback, useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { Listing } from "./types";

/**
 * This panel's servers for a page outside Servers. undefined while loading
 * and null when the list cannot be read, so a page can go on without it.
 */
export function useNodes() {
  const [list, setList] = useState<Listing | null>();
  const refresh = useCallback(async () => {
    try {
      setList(await api<Listing>("nodes"));
    } catch {
      setList((old) => old ?? null);
    }
  }, []);
  useEffect(() => {
    const reload = () => void refresh();
    reload();
    window.addEventListener("gtm:nodes-refresh", reload);
    return () => window.removeEventListener("gtm:nodes-refresh", reload);
  }, [refresh]);
  return { list, refresh };
}
