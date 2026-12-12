// MTU choices for GRE, from the measurements in docs/PERFORMANCE.md
// ("Measured on Iran to Europe paths"): 1400–1460 is one flat best band,
// 1280 is about 15% slower, and the keyed maximum brings no measured gain.

/** The smallest MTU the engine accepts (the IPv6 minimum). */
export const MIN_MTU = 1280;
/** The default for new tunnels: the middle of the best measured band. */
export const DEFAULT_MTU = 1430;
/** The best measured band, shown on the scale. */
export const BEST_BAND = { from: 1400, to: 1460 } as const;

export type MtuPresetId = "recommended" | "safe" | "maximum" | "compatible";
export type MtuPreset = { id: MtuPresetId; mtu: number };
/** Where a value sits against the measurements. */
export type MtuZone = "invalid" | "low" | "band" | "high";

/** The presets for a link whose largest accepted MTU is `max`, best first. */
export function mtuPresets(max: number): MtuPreset[] {
  const top = Math.max(MIN_MTU, Math.floor(max));
  return [
    { id: "recommended", mtu: Math.min(DEFAULT_MTU, top) },
    { id: "safe", mtu: Math.min(1400, top) },
    { id: "maximum", mtu: top },
    { id: "compatible", mtu: MIN_MTU },
  ];
}

/** The preset a value matches, if any (the first one when two share it). */
export function mtuPresetOf(value: number, max: number): MtuPresetId | "" {
  return mtuPresets(max).find((p) => p.mtu === value)?.id ?? "";
}

export function mtuZone(value: number, max: number): MtuZone {
  if (!Number.isInteger(value) || value < MIN_MTU || value > max)
    return "invalid";
  if (value < BEST_BAND.from) return "low";
  if (value <= BEST_BAND.to) return "band";
  return "high";
}

/** A value's position on the MIN_MTU–max scale, 0 to 100. */
export function mtuPercent(value: number, max: number): number {
  if (max <= MIN_MTU) return 100;
  const clamped = Math.min(max, Math.max(MIN_MTU, value));
  return Math.round((1000 * (clamped - MIN_MTU)) / (max - MIN_MTU)) / 10;
}
