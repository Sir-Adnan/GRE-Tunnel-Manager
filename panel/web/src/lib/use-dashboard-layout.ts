// The dashboard's layout, saved on the server with the list orders: the same
// on every device and part of each backup.
import { useEffect, useMemo } from "react";
import { toast } from "sonner";
import { useT } from "@/lib/i18n";
import {
  browserLayout,
  parseLayout,
  type DashboardLayout,
} from "@/lib/dashboard-layout";
import { currentOrders, ordersLoaded, saveOrder, useOrders } from "@/lib/order";
import type { Orders } from "@/lib/order-list";

const layoutOf = (orders: Orders) =>
  parseLayout({ order: orders.dashboard, hidden: orders["dashboard-hidden"] });

export function useDashboardLayout() {
  const orders = useOrders();
  const order = orders.dashboard,
    hidden = orders["dashboard-hidden"];
  return useMemo(() => parseLayout({ order, hidden }), [order, hidden]);
}

/** Saves what changed from the newest layout, so two quick changes both count. */
async function change(to: (current: DashboardLayout) => DashboardLayout) {
  const current = layoutOf(currentOrders());
  const next = to(current);
  const saves = [];
  if (!currentOrders().dashboard || next.order.join() !== current.order.join())
    saves.push(saveOrder("dashboard", [...next.order]));
  if (next.hidden.join() !== current.hidden.join())
    saves.push(saveOrder("dashboard-hidden", [...next.hidden]));
  return (await Promise.all(saves)).find(Boolean) ?? "";
}

export function useChangeLayout() {
  const t = useT();
  return (to: (current: DashboardLayout) => DashboardLayout) =>
    void change(to).then(
      (e) => e && toast.error(t("orderSaveFailed").replace("{e}", e)),
    );
}

const oldKey = "gtm.dashboard.v1";

/**
 * Releases up to v1.8.0 kept the layout in each browser. The first browser
 * that opens the dashboard hands its layout to the server; the others follow.
 */
export function useAdoptBrowserLayout() {
  useEffect(() => {
    if (!ordersLoaded()) return;
    try {
      const old = browserLayout(localStorage.getItem(oldKey));
      if (!old || currentOrders().dashboard) localStorage.removeItem(oldKey);
      else
        void change(() => old).then((e) => {
          if (!e) localStorage.removeItem(oldKey);
        });
    } catch {
      /* blocked storage holds no layout */
    }
  }, []);
}
