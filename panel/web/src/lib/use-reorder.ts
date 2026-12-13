// The Reorder mode of one list (components/ReorderList): on or off, and
// saving with a message that can undo it.
import { useState } from "react";
import { toast } from "sonner";
import { useT } from "@/lib/i18n";
import { saveOrder } from "@/lib/order";
import { mergeOrder, type OrderList } from "@/lib/order-list";

export function useReorder(list: OrderList) {
  const t = useT();
  const [active, setActive] = useState(false);
  /**
   * `full` is the whole list as it stands; `shown` is the part being ordered
   * (all of it, or what a filter left), which trades places within itself.
   */
  async function save(
    full: readonly string[],
    shown: readonly string[],
    next: readonly string[],
  ) {
    const put = async (ids: readonly string[]) => {
      const e = await saveOrder(list, [...ids]);
      if (e) toast.error(t("orderSaveFailed").replace("{e}", e));
      return !e;
    };
    if (!(await put(mergeOrder(full, shown, next)))) return;
    setActive(false);
    toast.success(t("orderSaved"), {
      action: { label: t("undo"), onClick: () => void put(full) },
    });
  }
  return {
    active,
    start: () => setActive(true),
    stop: () => setActive(false),
    save,
  };
}
