// The engines that forward in the kernel: ranges stay one rule, addresses
// stay in one family and no process sees the packets. Framework-free.
import type { Inventory } from "./api";

export const kernelEngines = ["nftables", "iptables"];
export const isKernel = (engine: string) => kernelEngines.includes(engine);

/** The engine for a forward nobody chose one for: nftables, then iptables, then Realm (it also carries UDP). */
export function forwardEngine(inventory: Pick<Inventory, "components">) {
  const installed = new Set(
    inventory.components.filter((c) => c.installed).map((c) => c.id),
  );
  return (
    [...kernelEngines, "realm"].find((engine) => installed.has(engine)) ??
    "nftables"
  );
}
