import {
  sourceFamily,
  type EchoFamily,
  type EchoPolicy,
  type FirewallSettings,
} from "./model.ts";
export const families = ["4", "6"] as const;
export const privateSources: Record<EchoFamily, string[]> = {
  "4": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
  "6": ["fc00::/7", "fe80::/10"],
};
export function echoProblem(s: FirewallSettings) {
  for (const f of families) {
    const p = s.echo?.[f];
    if (!p) continue;
    if (
      p.mode === "limit" &&
      (!Number.isInteger(p.rate) || !p.rate || p.rate < 1 || p.rate > 1000)
    )
      return "echoRateError";
    if (
      p.mode === "allow" &&
      (!p.sources?.length ||
        p.sources.length > 128 ||
        p.sources.some((v) => sourceFamily(v) !== Number(f)))
    )
      return "echoSourcesError";
  }
}
export function withEcho(
  s: FirewallSettings,
  f: EchoFamily,
  policy?: EchoPolicy,
): FirewallSettings {
  const echo = { ...s.echo };
  if (policy) echo[f] = policy;
  else delete echo[f];
  return { ...s, echo };
}
export function parseTrusted(value: string) {
  return [...new Set(value.split(/[\s,،]+/).filter(Boolean))];
}
