import type { Connection, Target } from "../../lib/api.ts";
import { isHostname } from "../../lib/ports.ts";
import { selectionShares } from "../connections/form/affinity.ts";
import { preferredTargets } from "../connections/nft-policy.ts";

export function sourceCapacity(c: Connection, flows: number) {
  if (
    c.engine !== "nftables" ||
    c.snat !== "masquerade" ||
    !Number.isSafeInteger(flows) ||
    flows < 1 ||
    flows > 1000000000 ||
    c.targets.some(
      (t) => isHostname(t.ip) || (t.port_last && t.port_last !== t.port),
    )
  )
    return;
  const sources = c.snat_pool?.length || 1;
  const share = (targets: Target[]) => {
    const active = preferredTargets(targets);
    if (!active.length) return;
    return Math.max(...selectionShares(c.targets, active, c.strategy));
  };
  const current = share(c.targets);
  if (!current) return;
  let worst = 0;
  for (const target of preferredTargets(c.targets)) {
    const after = share(c.targets.filter((t) => t !== target));
    if (after == null) {
      worst = 0;
      break;
    }
    worst = Math.max(after, worst);
  }
  const usage = (fraction: number) =>
    (100 * flows * fraction) / (64512 * sources);
  return {
    sources,
    peak: usage(current),
    failure: worst ? usage(worst) : undefined,
    recommended: Math.ceil((flows * Math.max(current, worst)) / (64512 * 0.8)),
  };
}
