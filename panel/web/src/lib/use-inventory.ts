import { useCallback, useEffect, useMemo, useState } from "react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import type { Inventory } from "@/lib/api";
import { usePoll } from "@/lib/use-poll";
import { errorMessage } from "@/lib/i18n";
import { loadOrders, useOrders } from "@/lib/order";
import { orderInventory } from "@/lib/order-list";

/** The inventory with the newest saved order, so a list never jumps after it shows. */
async function read() {
  const [value] = await Promise.all([
    api<Inventory>("inventory"),
    loadOrders(),
  ]);
  return value;
}

/**
 * Server inventory for the signed-in page. Loads on sign-in, optionally refreshes every 30 s while visible
 * (never during a running job), and is cleared from view on sign-out. Its lists stand in the order the user
 * saved (lib/order), which every page then follows.
 */
export function useInventory({
  authenticated,
  autoRefresh,
  paused,
}: {
  authenticated: boolean;
  autoRefresh: boolean;
  paused: boolean;
}) {
  const [inventory, setInventory] = useState<Inventory>();
  const [error, setError] = useState("");
  const refresh = useCallback(async () => {
    setInventory(await read());
    setError("");
  }, []);
  useEffect(() => {
    if (!authenticated) return;
    let alive = true;
    read()
      .then((value) => {
        if (alive) {
          setInventory(value);
          setError("");
        }
      })
      .catch((reason) => alive && setError(errorMessage(reason)));
    return () => {
      alive = false;
    };
  }, [authenticated]);
  usePoll(
    async (signal) => {
      try {
        const value = await api<Inventory>("inventory", undefined, signal);
        if (!signal.aborted) setInventory(value);
      } catch (reason) {
        if (!signal.aborted) toast.error(errorMessage(reason));
      }
    },
    {
      seconds: 30,
      enabled: authenticated && autoRefresh && !paused,
      immediate: false,
    },
  );
  // An order saved on another device shows on a page that is open here too,
  // without automatic refresh: once a minute and on return to the page.
  usePoll(loadOrders, { seconds: 60, enabled: authenticated });
  const orders = useOrders();
  const ordered = useMemo(
    () => inventory && orderInventory(inventory, orders),
    [inventory, orders],
  );
  return {
    inventory: authenticated ? ordered : undefined,
    error,
    refresh,
  };
}
