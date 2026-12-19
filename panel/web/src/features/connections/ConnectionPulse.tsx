// The details dialog's first view: speed, health, usage and protection of one
// connection, each as a short block that leads to its own page. The speed of
// now is on the route above; the block here says how the last minute went.
import { policyLabel } from "./nft-policy";
import { Shield } from "lucide-react";
import { CopyButton } from "@/components/CopyButton";
import { Status } from "@/components/shared";
import { endpoint, type Connection } from "@/lib/api";
import { connectionStatus } from "@/lib/connection-filters";
import type { Tone } from "@/lib/connection-tone";
import { useT } from "@/lib/i18n";
import { ConnectionBadges } from "@/features/check/ConnectionBadges";
import { connectionBadges } from "@/features/check/badges";
import type { FirewallStatus } from "@/features/firewall/model";
import type { HealthView } from "@/features/operations/types";
import {
  HealthBlock,
  PulseBlock,
  SpeedBlock,
  UsageBlock,
} from "./pulse-blocks";

export function ConnectionPulse({
  row,
  tone,
  health,
  firewall,
  navigate,
}: {
  row: Connection;
  tone: Tone;
  health?: HealthView;
  firewall?: FirewallStatus;
  navigate: (page: string, params?: Record<string, string>) => void;
}) {
  const t = useT();
  const guarded = connectionBadges(row, firewall).some((b) => b.firewall);
  return (
    <div className="pulse">
      <SpeedBlock id={row.id} navigate={navigate} />
      <HealthBlock id={row.id} health={health} navigate={navigate} />
      <UsageBlock id={row.id} navigate={navigate} />
      <PulseBlock
        icon={<Shield />}
        title={t("firewall")}
        onOpen={() => navigate("firewall", { connection: row.id })}
      >
        <ConnectionBadges row={row} firewall={firewall} />
        {!guarded && (
          <p className="pulse-note">
            {t(firewall ? "pulseFirewallOpen" : "pulseFirewallUnknown")}
          </p>
        )}
      </PulseBlock>
      <dl className="pulse-facts">
        <div>
          <dt>{t("status")}</dt>
          <dd>
            <Status value={connectionStatus(row)} tone={tone} />
          </dd>
        </div>
        <div>
          <dt>{t("protocol")}</dt>
          <dd>
            <bdi>{row.protocol.toUpperCase()}</bdi>
          </dd>
        </div>
        <div>
          <dt>{t("strategy")}</dt>
          <dd>{policyLabel(row, t)}</dd>
        </div>
        <div className="col-span-2 md:col-span-1">
          <dt>{t("listener")}</dt>
          <dd>
            <CopyButton
              variant="ghost"
              size="sm"
              dir="ltr"
              className="-ms-2 h-auto max-w-[calc(100%+0.5rem)] min-w-0 text-start font-mono [overflow-wrap:anywhere] whitespace-normal"
              text={endpoint(row.bind, row.ports)}
              label={endpoint(row.bind, row.ports)}
            />
          </dd>
        </div>
      </dl>
    </div>
  );
}
