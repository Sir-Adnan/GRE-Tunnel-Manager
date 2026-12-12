// When each bar of the shared health timeline starts. Framework-free.
export type HealthSpan = "24h" | "30d";

const hour = 3600000;
const day = 86400000;

const hourStart = (time: string) =>
  Math.floor(new Date(time).getTime() / hour) * hour;

/** The start of bar i of `count`, oldest first. */
export function barTime(
  span: HealthSpan,
  time: string,
  count: number,
  i: number,
): number {
  return span === "24h"
    ? hourStart(time) - (count - 1 - i) * hour
    : new Date(time).getTime() - (count - 1 - i) * day;
}
