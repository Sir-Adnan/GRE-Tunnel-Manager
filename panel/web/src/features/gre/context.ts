import { createContext } from "react";

/**
 * Sets a tested MTU on one GRE tunnel (owner gre-tun-N). The health page
 * provides it; tools deeper in the status list use it without prop drilling.
 * Undefined where tunnels cannot be changed.
 */
export const GreApplyMtu = createContext<
  ((owner: string, mtu: number) => Promise<void>) | undefined
>(undefined);
