// What can be done with one tunnel: the switch and edit in the row, the rest
// in one menu (a sheet on phones). The same list serves the table and cards.
import type { ReactNode } from "react";
import {
  ArrowLeftRight,
  Code2,
  CopyPlus,
  FileText,
  Info,
  Pencil,
  RotateCw,
  ShieldCheck,
  Stethoscope,
  Trash2,
} from "lucide-react";
import { ActionMenu, type MenuAction } from "@/components/ActionMenu";
import { ActionButton } from "@/components/help";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import type { Resource } from "@/lib/api";
import { useT } from "@/lib/i18n";
import { isGRE, isOn } from "./model";

export type TunnelCommand =
  | "details"
  | "edit"
  | "duplicate"
  | "peer"
  | "protect"
  | "diagnose"
  | "restart"
  | "logs"
  | "config"
  | "toggle"
  | "delete";

type Act = (command: TunnelCommand, resource: Resource) => void;

export function TunnelSwitch({
  resource,
  busy,
  act,
}: {
  resource: Resource;
  busy: boolean;
  act: Act;
}) {
  const t = useT();
  const on = isOn(resource);
  const label = `${t(on ? "greTurnOff" : "greTurnOn")} ${resource.name}`;
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span className="inline-flex min-h-9 items-center px-1.5">
          <Switch
            size="sm"
            aria-label={label}
            checked={on}
            disabled={busy}
            onCheckedChange={() => act("toggle", resource)}
          />
        </span>
      </TooltipTrigger>
      <TooltipContent>{label}</TooltipContent>
    </Tooltip>
  );
}

export function TunnelActions({
  resource,
  busy,
  act,
  bar = false,
  menuOpen,
  onMenuOpenChange,
}: {
  resource: Resource;
  busy: boolean;
  act: Act;
  /** The phone card's form: named buttons that share the width. */
  bar?: boolean;
  menuOpen?: boolean;
  onMenuOpenChange?: (open: boolean) => void;
}) {
  const t = useT();
  const gre = isGRE(resource);
  const item = (
    id: TunnelCommand,
    label: string,
    icon: ReactNode,
    destructive?: boolean,
  ): MenuAction => ({
    id,
    label: t(label),
    icon,
    destructive,
    onSelect: () => act(id, resource),
  });
  return (
    <div
      className={bar ? "card-actions" : "row-actions"}
      role="group"
      aria-label={`${t("actions")} ${resource.name}`}
    >
      {bar ? (
        <>
          <Button
            variant="ghost"
            disabled={busy}
            aria-label={`${t("edit")} ${resource.name}`}
            onClick={() => act("edit", resource)}
          >
            <Pencil data-icon="inline-start" />
            {t("edit")}
          </Button>
          <Button
            variant="ghost"
            aria-label={`${t("tunnelDetails")} ${resource.name}`}
            onClick={() => act("details", resource)}
          >
            <Info data-icon="inline-start" />
            {t("detailsShort")}
          </Button>
        </>
      ) : (
        <>
          <TunnelSwitch resource={resource} busy={busy} act={act} />
          <ActionButton
            variant="ghost"
            size="icon"
            label={`${t("edit")} ${resource.name}`}
            disabled={busy}
            onClick={() => act("edit", resource)}
          >
            <Pencil />
          </ActionButton>
        </>
      )}
      <ActionMenu
        label={`${t("moreActions")} ${resource.name}`}
        title={resource.name}
        disabled={busy}
        open={menuOpen}
        onOpenChange={onMenuOpenChange}
        groups={[
          [
            item("details", "tunnelDetails", <Info />),
            item("peer", "tunnelPeerOpen", <ArrowLeftRight />),
            ...(gre ? [] : [item("duplicate", "duplicate", <CopyPlus />)]),
            item("protect", "protectTitle", <ShieldCheck />),
          ],
          [
            ...(gre ? [item("diagnose", "diagOpen", <Stethoscope />)] : []),
            item("restart", "restart", <RotateCw />),
            item("logs", "logs", <FileText />),
            item("config", "viewConfig", <Code2 />),
          ],
          [item("delete", "delete", <Trash2 />, true)],
        ]}
      />
    </div>
  );
}
