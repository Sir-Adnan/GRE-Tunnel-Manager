import type { HealthSettings } from "../operations/types";

type Policy = Pick<HealthSettings, "failback_delay" | "flap_guard">;

export function validFailback({ failback_delay: seconds, flap_guard }: Policy) {
  return (
    Number.isInteger(seconds) &&
    seconds >= (flap_guard ? 1 : 0) &&
    seconds <= 900
  );
}

export function recoverySteps({ failback_delay: seconds, flap_guard }: Policy) {
  if (!flap_guard) return [seconds];
  return [seconds, Math.min(900, seconds * 2), Math.min(900, seconds * 4)];
}
