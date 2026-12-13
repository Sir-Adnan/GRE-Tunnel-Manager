// The first view of a tunnel's details: speed, health and usage as short
// blocks, the connections that ride on it, and its settings as plain facts.
import type { ReactNode } from "react";
import { Link2 } from "lucide-react";
import { CopyButton } from "@/components/CopyButton";
import { Status } from "@/components/shared";
import {
  HealthBlock,
  PulseBlock,
  SpeedBlock,
  UsageBlock,
} from "@/features/connections/pulse-blocks";
import { dependents, greId } from "@/features/gre/model";
import { transportLabel } from "@/features/reverse/engines";
import type { HealthView } from "@/features/operations/types";
import type { Connection, Resource } from "@/lib/api";
import { useT } from "@/lib/i18n";
import { innerHere, isGRE } from "./model";

type Navigate = (page: string, params?: Record<string, string>) => void;

/** The connections that lose their path without this tunnel. */
function Riders({
  list,
  navigate,
}: {
  list: Connection[];
  navigate: Navigate;
}) {
  const t = useT();
  return (
    <PulseBlock
      icon={<Link2 />}
      title={t("tunnelRidersTitle")}
      onOpen={() => navigate("connections")}
    >
      {list.length ? (
        <ul className="tunnel-riders">
          {list.map((c) => (
            <li key={c.id}>
              <button
                type="button"
                onClick={() => navigate("connections", { connection: c.id })}
              >
                <bdi className="truncate">{c.name}</bdi>
                <bdi dir="ltr" className="font-mono">
                  :{c.ports}
                </bdi>
              </button>
            </li>
          ))}
        </ul>
      ) : (
        <p className="pulse-note">{t("tunnelRidersNone")}</p>
      )}
    </PulseBlock>
  );
}

export function TunnelPulse({
  resource: r,
  health,
  connections,
  navigate,
}: {
  resource: Resource;
  health?: HealthView;
  connections: Connection[];
  navigate: Navigate;
}) {
  const t = useT();
  const gre = isGRE(r);
  const copy = (value?: string) =>
    value ? (
      <CopyButton
        variant="ghost"
        size="sm"
        dir="ltr"
        className="-ms-2 h-auto max-w-[calc(100%+0.5rem)] min-w-0 text-start font-mono [overflow-wrap:anywhere] whitespace-normal"
        text={value}
        label={value}
      />
    ) : (
      "—"
    );
  const facts: [string, ReactNode][] = [
    ["status", <Status key="status" value={r.status} />],
    ["tunnelBoot", t(r.boot === "disabled" ? "off" : "on")],
    ...((gre
      ? [
          ["tunnelID", greId(r)],
          ["role", t(r.role === "iran" ? "greRoleIran" : "greRoleKharej")],
          ["interface", <bdi key="interface">{r.interface}</bdi>],
          ["mtu", r.mtu || t("default")],
          ["tunnelInnerHere", copy(innerHere(r))],
          ["tunnelInnerThere", copy(r.peer)],
        ]
      : [
          [
            "role",
            t(r.role === "entrance" ? "tunnelEntrance" : "tunnelDestination"),
          ],
          [
            "transport",
            <bdi key="transport">
              {r.transport ? transportLabel(r.engine, r.transport) : "—"}
            </bdi>,
          ],
          ["controlPort", r.control ?? "—"],
          ...(r.target ? [["tunnelTarget", copy(r.target)]] : []),
        ]) as [string, ReactNode][]),
  ];
  return (
    <div className="pulse">
      <SpeedBlock id={r.id} navigate={navigate} />
      <HealthBlock id={r.id} health={health} navigate={navigate} />
      <UsageBlock id={r.id} navigate={navigate} />
      {gre && <Riders list={dependents(r, connections)} navigate={navigate} />}
      <dl className="pulse-facts is-even">
        {facts.map(([key, value]) => (
          <div key={key}>
            <dt>{t(key)}</dt>
            <dd className="tabular-nums">{value}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}
