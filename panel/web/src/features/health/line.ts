// This server's own line: which weak paths it explains and what helps. When
// packets go missing between this server and its provider, every path looks
// weak, so the page says it once. Framework-free; unit-tested in
// tests/health-line.test.mjs.
import type { HealthView, ServerLine } from "../operations/types.ts";
import type { Cause } from "./cause.ts";

/** Loss and the jitter that comes with it have the line as their cause. */
export function explainedByLine(
  owner: string,
  cause: Pick<Cause, "key">,
  line: ServerLine | undefined,
): boolean {
  return Boolean(
    line?.trouble &&
    line.affected?.includes(owner) &&
    (cause.key === "loss" || cause.key === "jitter"),
  );
}

export type LineAdvice = "steal" | "queue" | "port" | "split" | "provider";

/** Common port speeds in bits per second. */
const ports = [1e8, 1e9, 2.5e9, 1e10];

/** The port speed the busiest moment nearly reached, if any. */
export function fullPort(peak: number | undefined): number | undefined {
  return peak == null
    ? undefined
    : ports.find((port) => peak >= port * 0.85 && peak <= port * 1.05);
}

/** What helps, the most likely reason first. */
export function lineAdvice(
  line: ServerLine,
  host: HealthView["host"],
): LineAdvice[] {
  const out: LineAdvice[] = [];
  if (fullPort(line.peak_bps)) out.push("port");
  if ((host?.steal_percent ?? 0) >= 10) out.push("steal");
  // One queue means one processor takes every packet; it matters under load.
  if (line.queues === 1 && (line.cpus ?? 1) > 1 && (line.peak_bps ?? 0) >= 2e8)
    out.push("queue");
  if ((line.peak_bps ?? 0) >= 2e8) out.push("split");
  out.push("provider");
  return out;
}
