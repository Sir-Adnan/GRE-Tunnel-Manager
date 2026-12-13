import { ArrowLeft, ArrowLeftRight, Server } from "lucide-react";
import { useT } from "@/lib/i18n";
import { engineName } from "@/lib/format";
import { FormSection } from "@/components/FormSection";
import { operable, type HubExit } from "../hub-model";
import { pairAddress } from "../pair-address";
import { ServerPicks } from "../ServerPicks";
import type { Node } from "../types";

/** What an exit already has with this entrance, in two words. */
function linkNote(exit: HubExit, t: (key: string) => string) {
  if (exit.state === "connected") return "GRE";
  if (exit.reverse.length) return engineName(exit.reverse[0].engine);
  return exit.state === "one-side" ? t("hubState_one_side") : undefined;
}

/**
 * The entrance on one side and its exits on the other, with the direction the
 * link is made in between: exits dial the entrance in a reverse tunnel.
 */
export function ServersSection({
  nodes,
  exits,
  entrance,
  chosen,
  max,
  reverse,
  description,
  blocked: ownRule,
  onEntrance,
  onChosen,
}: {
  nodes: Node[];
  /** Every possible exit of the chosen entrance. */
  exits: HubExit[];
  entrance: string;
  chosen: ReadonlySet<string>;
  max: number;
  reverse: boolean;
  description: string;
  /** Why a reachable server still cannot take part, if so. */
  blocked?: (node: Node) => string | undefined;
  onEntrance: (id: string) => void;
  onChosen: (next: Set<string>) => void;
}) {
  const t = useT();
  const blocked = (node: Node) =>
    operable(node)
      ? ownRule?.(node)
      : t(node.status === "online" ? "serverReadOnly" : "hubOffline");
  return (
    <FormSection
      icon={<Server />}
      title={t("pairServers")}
      description={description}
    >
      <div className="server-route">
        <div className="server-route-side">
          <span className="server-route-role">{t("connectEntrance")}</span>
          <ServerPicks
            name="servers-entrance"
            label={t("connectEntrance")}
            servers={nodes
              .filter((n) => n.status !== "revoked")
              .map((node) => ({
                node,
                address: pairAddress(node.inventory?.host),
                reason: blocked(node),
              }))}
            value={new Set([entrance])}
            onChange={(next) => onEntrance([...next][0])}
          />
        </div>
        <div
          className="server-route-wire"
          data-reverse={reverse || undefined}
          aria-hidden
        >
          <span>{reverse ? <ArrowLeft /> : <ArrowLeftRight />}</span>
        </div>
        <div className="server-route-side">
          <span className="server-route-role">{t("connectExits")}</span>
          <ServerPicks
            multiple
            name="servers-exits"
            label={t("connectExits")}
            max={max}
            servers={exits.map((exit) => ({
              node: exit.node,
              address: exit.address,
              reason: blocked(exit.node),
              note: linkNote(exit, t),
            }))}
            value={chosen}
            onChange={onChosen}
          />
        </div>
      </div>
    </FormSection>
  );
}
