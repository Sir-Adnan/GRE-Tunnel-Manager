// Health choices of one owner (framework-free; ProtectionFields renders them).
import type { HealthSettings, HealthCheck } from "@/features/operations/types";

export type Protection = {
  check?: HealthCheck;
  monitor: boolean;
  failover: boolean;
  notify: boolean;
  enable_health: boolean;
};

/** Full rounds also check failover destinations and reset the fast timer. */
export function failoverSchedule(
  settings: HealthSettings | undefined,
  draft: Protection,
  eligible?: boolean,
) {
  if (
    !settings ||
    !(settings.enabled || draft.enable_health) ||
    !eligible ||
    draft.check?.method === "passive" ||
    !draft.monitor ||
    !draft.failover
  )
    return undefined;
  return {
    interval: Math.min(settings.interval, settings.failover_interval),
    failures: settings.fail_threshold,
    successes: settings.recover_threshold,
  };
}

/** The current choices of an owner (defaults for a new one). */
export function protectionOf(
  settings: HealthSettings | undefined,
  id?: string,
): Protection {
  if (!settings || !id)
    return {
      monitor: true,
      failover: true,
      notify: true,
      enable_health: false,
    };
  return {
    check: settings.checks?.[id],
    monitor: !(settings.ignore || []).includes(id),
    failover: settings.failover.includes(id),
    notify: !(settings.quiet || []).includes(id),
    enable_health: false,
  };
}

export const sameProtection = (a: Protection, b: Protection) =>
  (a.check?.method ?? "auto") === (b.check?.method ?? "auto") &&
  a.check?.name === b.check?.name &&
  a.check?.port === b.check?.port &&
  a.monitor === b.monitor &&
  a.failover === b.failover &&
  a.notify === b.notify &&
  a.enable_health === b.enable_health;
