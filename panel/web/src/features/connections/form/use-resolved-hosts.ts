// What the domain destinations resolve to: undefined = checking, null = the
// lookup failed, [] = no address. Saved names start with their last answer.
import { useState } from "react";
import { api, type Inventory } from "@/lib/api";

export type Resolved = Record<string, string[] | null | undefined>;

export function useResolvedHosts(inventory: Inventory, family: 4 | 6) {
  const [resolved, setResolved] = useState<Resolved>(() =>
    Object.fromEntries(
      (inventory.dns ?? []).map((name) => [name.name, name.addresses]),
    ),
  );
  async function resolve(host: string) {
    if (resolved[host]) return;
    setResolved((all) => ({ ...all, [host]: undefined }));
    let addresses: string[] | null = null;
    try {
      const out = await api<{ addresses: string[] }>(
        `dns/resolve?name=${encodeURIComponent(host)}&family=${family}`,
      );
      addresses = out.addresses;
    } catch {
      /* null: the form says it does not resolve */
    }
    setResolved((all) => ({ ...all, [host]: addresses }));
  }
  return { resolved, resolve };
}
