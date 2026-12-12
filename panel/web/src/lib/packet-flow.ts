// How fast measured traffic moves along a drawn wire. Framework-free;
// shared by the network map and every route line.

export type Rate = { received: number; sent: number };

/**
 * Seconds one packet needs along a wire: 3.2 s at a few kbps down to 0.9 s at
 * a gigabit, in four steps so a small change of speed does not restart it.
 * Undefined below 8 kbps: no traffic worth drawing, so nothing moves.
 */
export function packetSeconds(bytesPerSecond: number): number | undefined {
  const bits = bytesPerSecond * 8;
  if (bits < 8e3) return undefined;
  return bits < 1e6 ? 3.2 : bits < 2e7 ? 2.2 : bits < 2e8 ? 1.5 : 0.9;
}

/** Below 1 kbps only keep-alives pass, not traffic. */
export const isIdle = (bytesPerSecond: number) => bytesPerSecond < 125;
