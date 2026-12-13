// The order of every list and the dashboard layout, set by drag and drop and
// saved on the server: one order for every page and every device, and part of
// each backup. Order is presentation only; it never changes configuration.
import { useSyncExternalStore } from "react";
import { api } from "@/lib/api";
import { errorMessage } from "@/lib/i18n";
import type { OrderList, Orders } from "./order-list.ts";

let orders: Orders = {};
let loaded = false;
// A read that started before a save must not bring the old order back.
let saves = 0;
let saving = 0;
let queue: Promise<unknown> = Promise.resolve();
let reading: Promise<void> | undefined;
const listeners = new Set<() => void>();

function publish(next: Orders) {
  if (JSON.stringify(next) === JSON.stringify(orders)) return;
  orders = next;
  for (const listener of listeners) listener();
}

async function read() {
  const before = saves;
  try {
    const value = await api<Orders | null>("order");
    if (before !== saves || saving) return;
    loaded = true;
    publish(value ?? {});
  } catch {
    /* the list keeps the order it has */
  }
}

/** Reads the saved order again; without an answer the known one stays. */
export const loadOrders = () =>
  (reading ??= read().finally(() => {
    reading = undefined;
  }));

/**
 * Saves one list's order, at once on this page and one request at a time on
 * the server. Answers what went wrong, or "".
 */
export function saveOrder(list: OrderList, ids: string[]): Promise<string> {
  const previous = orders[list];
  saves += 1;
  saving += 1;
  publish({ ...orders, [list]: ids });
  const done = queue.then(async () => {
    try {
      await api("order", { list, ids });
      return "";
    } catch (e) {
      // Put it back, unless a newer change has replaced it meanwhile.
      if (orders[list] === ids) publish({ ...orders, [list]: previous });
      return errorMessage(e);
    } finally {
      saving -= 1;
    }
  });
  queue = done;
  return done;
}

export const currentOrders = () => orders;
/** The server has answered once, so an absent list is really not saved. */
export const ordersLoaded = () => loaded;

export function useOrders(): Orders {
  return useSyncExternalStore((listener) => {
    listeners.add(listener);
    return () => listeners.delete(listener);
  }, currentOrders);
}
