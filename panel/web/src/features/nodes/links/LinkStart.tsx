// The way to the first tunnel between servers, checked off as it is done.
import { Network, Plus } from "lucide-react";
import { Steps } from "@/components/Steps";
import { CommandBlock } from "@/components/CommandBlock";
import { Button } from "@/components/ui/button";
import { agentCommand } from "@/lib/commands";
import { useT } from "@/lib/i18n";
import { operable } from "../hub-model";
import type { Node } from "../types";

export function LinkStart({
  nodes,
  onInvite,
  onConnect,
}: {
  nodes: Node[];
  onInvite: () => void;
  onConnect: () => void;
}) {
  const t = useT();
  const joined = nodes.filter((n) => !n.local && n.status !== "revoked");
  const ready = nodes.filter(operable).length >= 2;
  const online = joined.some((n) => n.status === "online");
  return (
    <section className="node-start" aria-labelledby="link-start-title">
      <div className="node-start-head">
        <h2 id="link-start-title">{t("linkStartTitle")}</h2>
        <p>{t("linkStartHelp")}</p>
      </div>
      <Steps
        label={t("linkStartTitle")}
        steps={[
          {
            id: "invite",
            title: t("linkStepInvite"),
            help: t("linkStepInviteHelp"),
            done: joined.length > 0,
            children: joined.length === 0 && (
              <Button size="sm" onClick={onInvite}>
                <Plus data-icon="inline-start" />
                {t("addNode")}
              </Button>
            ),
          },
          {
            id: "ready",
            title: t("linkStepReady"),
            help: t(
              online && !ready ? "linkStepReadyOperations" : "hubStepRunHelp",
            ),
            done: ready,
            children: online && !ready && (
              <CommandBlock text={agentCommand(["--operations"])} />
            ),
          },
          {
            id: "connect",
            title: t("linkStepConnect"),
            help: t("linkStepConnectHelp"),
            children: ready && (
              <Button size="sm" onClick={onConnect}>
                <Network data-icon="inline-start" />
                {t("linkNew")}
              </Button>
            ),
          },
        ]}
      />
    </section>
  );
}
