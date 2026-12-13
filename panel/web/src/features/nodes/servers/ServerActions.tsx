// What can be done with one server; the same list serves the table and cards.
import type { ReactNode } from "react";
import {
  ArrowUpCircle,
  Cable,
  Info,
  ListTree,
  Pencil,
  Unplug,
} from "lucide-react";
import { ActionMenu, type MenuAction } from "@/components/ActionMenu";
import { ActionButton } from "@/components/help";
import { Button } from "@/components/ui/button";
import { useT } from "@/lib/i18n";
import { operable } from "../hub-model";
import type { Node } from "../types";
import type { ServerRow } from "./server-model";

export type ServerCommand =
  "details" | "connect" | "links" | "rename" | "agent" | "revoke";
export type ServerAct = (command: ServerCommand, node: Node) => void;

export function ServerActions({
  row: { node, links },
  act,
  bar = false,
  menuOpen,
  onMenuOpenChange,
}: {
  row: ServerRow;
  act: ServerAct;
  /** The phone card's form: named buttons that share the width. */
  bar?: boolean;
  menuOpen?: boolean;
  onMenuOpenChange?: (open: boolean) => void;
}) {
  const t = useT();
  const item = (
    id: ServerCommand,
    label: string,
    icon: ReactNode,
    destructive?: boolean,
  ): MenuAction => ({
    id,
    label: t(label),
    icon,
    destructive,
    onSelect: () => act(id, node),
  });
  const live = node.status !== "revoked";
  const ready = operable(node);
  return (
    <div
      className={bar ? "card-actions" : "row-actions"}
      role="group"
      aria-label={`${t("actions")} ${node.name}`}
    >
      {bar ? (
        <>
          <Button
            variant="ghost"
            disabled={!ready}
            aria-label={`${t("serverConnect")} ${node.name}`}
            onClick={() => act("connect", node)}
          >
            <Cable data-icon="inline-start" />
            {t("serverConnect")}
          </Button>
          <Button
            variant="ghost"
            aria-label={`${t("nodeDetails")} ${node.name}`}
            onClick={() => act("details", node)}
          >
            <Info data-icon="inline-start" />
            {t("detailsShort")}
          </Button>
        </>
      ) : (
        <>
          <ActionButton
            variant="ghost"
            size="icon"
            label={`${t("serverConnect")} ${node.name}`}
            disabled={!ready}
            onClick={() => act("connect", node)}
          >
            <Cable />
          </ActionButton>
          <ActionButton
            variant="ghost"
            size="icon"
            label={`${t("nodeDetails")} ${node.name}`}
            onClick={() => act("details", node)}
          >
            <Info />
          </ActionButton>
        </>
      )}
      <ActionMenu
        label={`${t("moreActions")} ${node.name}`}
        title={node.name}
        open={menuOpen}
        onOpenChange={onMenuOpenChange}
        groups={[
          [
            item("details", "nodeDetails", <Info />),
            ...(ready ? [item("connect", "serverConnect", <Cable />)] : []),
            ...(links.length
              ? [item("links", "serverLinks", <ListTree />)]
              : []),
          ],
          node.local || !live
            ? []
            : [
                item("rename", "serverRename", <Pencil />),
                item("agent", "serverAgent", <ArrowUpCircle />),
              ],
          node.local || !live
            ? []
            : [item("revoke", "revokeNode", <Unplug />, true)],
        ]}
      />
    </div>
  );
}
