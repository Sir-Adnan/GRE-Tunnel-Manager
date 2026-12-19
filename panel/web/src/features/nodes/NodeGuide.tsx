import { useState } from "react";
import { Plus, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { FieldGroup } from "@/components/ui/field";
import { TextField } from "@/components/shared";
import { CommandBlock } from "@/components/CommandBlock";
import { HelpTip } from "@/components/help";
import { Steps } from "@/components/Steps";
import { useT } from "@/lib/i18n";
import { controllerCommand } from "./setup";

/**
 * Connecting another server, step by step. Steps check off from what the
 * panel already knows: the Agent listener is on, a server has joined.
 */
export function NodeGuide({
  enabled,
  joined,
  refresh,
  onAdd,
}: {
  enabled: boolean;
  /** Another server has enrolled. */
  joined: boolean;
  refresh: () => void;
  onAdd?: () => void;
}) {
  const t = useT();
  const [host, setHost] = useState(window.location.hostname);
  const command = controllerCommand(host);
  return (
    <div className="flex min-w-0 flex-col gap-5">
      <div className="flex items-start gap-2 rounded-xl border bg-muted/20 p-3">
        <p className="flex-1 text-body leading-relaxed">
          {t("nodeSetupRoles")}
        </p>
        <HelpTip label={t("nodeRoles")}>{t("nodeCapabilitiesHelp")}</HelpTip>
      </div>
      <Steps
        label={t("nodeGuide")}
        steps={[
          {
            id: "controller",
            title: t("nodeStepController"),
            help: enabled
              ? t("nodeStepControllerDone")
              : t("controllerSetupStep"),
            done: enabled,
            children: !enabled && (
              <>
                <FieldGroup>
                  <TextField
                    id="controller-address"
                    label={t("controllerAddress")}
                    dir="ltr"
                    value={host}
                    onChange={(e) => setHost(e.target.value)}
                    maxLength={253}
                  />
                </FieldGroup>
                {command && <CommandBlock text={command} />}
                <p className="text-xs leading-6 text-muted-foreground">
                  {t("controllerHTTPNote")}
                </p>
                <Button variant="outline" size="sm" onClick={refresh}>
                  <RefreshCw data-icon="inline-start" />
                  {t("nodeStepControllerCheck")}
                </Button>
              </>
            ),
          },
          {
            id: "code",
            title: t("nodeStepInvite"),
            help: t("nodeStepInviteHelp"),
            done: joined,
            children: enabled && onAdd && (
              <Button size="sm" onClick={onAdd}>
                <Plus data-icon="inline-start" />
                {t("addNode")}
              </Button>
            ),
          },
          {
            id: "agent",
            title: t("nodeStepAgent"),
            help: t("nodeStepAgentHelp"),
            done: joined,
          },
          { id: "use", title: t("nodeStepUse"), help: t("nodeStepUseHelp") },
        ]}
      />
      <details className="rounded-lg border p-3">
        <summary className="cursor-pointer text-sm font-medium">
          {t("advanced")}
        </summary>
        <div className="mt-3 flex flex-col gap-3 text-sm leading-7 text-muted-foreground">
          <p>{t("localGuide")}</p>
          <p>{t("nodeRecoveryGuide")}</p>
        </div>
      </details>
    </div>
  );
}
