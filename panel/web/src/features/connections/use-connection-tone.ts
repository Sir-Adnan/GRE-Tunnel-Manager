// One verdict per connection for every list that shows it (Connections and the
// dashboard): its service state, its health checks and what the firewall does.
import { useCallback, useEffect } from "react";
import { useLoaded } from "@/features/operations/hooks";
import { connectionBadges, firewallChanged } from "@/features/check/badges";
import { connectionTone, type Tone } from "@/lib/connection-tone";
import { connectionStatus } from "@/lib/connection-filters";
import type { Connection } from "@/lib/api";
import type { FirewallStatus } from "@/features/firewall/model";
import type { HealthStatus, HealthView } from "@/features/operations/types";

/** An owner's health state; "off" when it is not monitored. */
export function healthState(
  health: HealthView | undefined,
  id: string,
): HealthStatus | "off" {
  if (!health?.settings.enabled || health.settings.ignore?.includes(id))
    return "off";
  return health.owners.find((o) => o.owner === id)?.status ?? "unknown";
}

export function useConnectionTone(health: HealthView | undefined) {
  // Badges only; a host without the firewall report simply shows fewer. The
  // report starts a process on the server and rules rarely change by
  // themselves, so it is read every five minutes and after every change here.
  const { value: firewall, reload } = useLoaded<FirewallStatus>(
    "firewall",
    () => 300,
  );
  useEffect(() => {
    const changed = () => void reload();
    window.addEventListener(firewallChanged, changed);
    return () => window.removeEventListener(firewallChanged, changed);
  }, [reload]);
  const toneOf = useCallback(
    (row: Connection): Tone =>
      connectionTone(
        { status: connectionStatus(row), enabled: row.enabled },
        healthState(health, row.id),
        connectionBadges(row, firewall),
      ),
    [health, firewall],
  );
  return { firewall, toneOf };
}
