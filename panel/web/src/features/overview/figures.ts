// The numbers behind the dashboard's small drawings. Framework-free;
// unit-tested in tests/dashboard-figures.test.mjs.

/** The mean uptime of every hour over all paths that were measured in it, oldest first. */
export function hourlyMean(
  owners: readonly { hours: readonly (number | null)[] }[],
): (number | null)[] {
  return Array.from({ length: 24 }, (_, hour) => {
    const known = owners.flatMap((o) => o.hours[hour] ?? []);
    return known.length
      ? known.reduce((sum, v) => sum + v, 0) / known.length
      : null;
  });
}

/** How full a processor or a memory is, in the words of the state colors. */
export function loadTone(percent: number | null | undefined) {
  if (percent == null) return undefined;
  if (percent >= 92) return "problem";
  return percent >= 80 ? "warn" : "ok";
}

/** A path that still answers and a busy server are warnings; everything else on the list is a problem. */
export function issueTone(item: { kind: string; detail: string }) {
  return item.kind === "load" ||
    item.kind === "line" ||
    (item.kind === "health" && item.detail === "degraded")
    ? "warn"
    : "problem";
}
