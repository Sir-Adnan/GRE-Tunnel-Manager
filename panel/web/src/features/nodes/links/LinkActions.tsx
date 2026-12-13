// What can be done with one link. The switch, the edit and the delete reach
// both servers; the same list serves the table and the cards.
import type { ReactNode } from "react";
import {
  ArrowUpRight,
  CopyPlus,
  Info,
  Pencil,
  Trash2,
  Wrench,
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
import { useT } from "@/lib/i18n";
import {
  linkOn,
  localEnd,
  missingSide,
  type LinkRow,
  type ServerLink,
} from "./link-model";

export type LinkCommand =
  "details" | "edit" | "toggle" | "another" | "open" | "delete";
export type LinkAct = (command: LinkCommand, link: ServerLink) => void;

export function LinkSwitch({
  link,
  busy,
  act,
}: {
  link: ServerLink;
  busy: boolean;
  act: LinkAct;
}) {
  const t = useT();
  const on = linkOn(link);
  const label = `${t(on ? "linkTurnOff" : "linkTurnOn")} · ${link.name}`;
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span className="inline-flex min-h-9 items-center px-1.5">
          <Switch
            size="sm"
            aria-label={label}
            checked={on}
            disabled={busy || !!missingSide(link)}
            onCheckedChange={() => act("toggle", link)}
          />
        </span>
      </TooltipTrigger>
      <TooltipContent>{label}</TooltipContent>
    </Tooltip>
  );
}

export function LinkActions({
  row: { link },
  busy,
  act,
  bar = false,
  menuOpen,
  onMenuOpenChange,
}: {
  row: LinkRow;
  /** A job is changing this link. */
  busy: boolean;
  act: LinkAct;
  /** The phone card's form: named buttons that share the width. */
  bar?: boolean;
  menuOpen?: boolean;
  onMenuOpenChange?: (open: boolean) => void;
}) {
  const t = useT();
  const item = (
    id: LinkCommand,
    label: string,
    icon: ReactNode,
    destructive?: boolean,
  ): MenuAction => ({
    id,
    label: t(label),
    icon,
    destructive,
    onSelect: () => act(id, link),
  });
  const fix = !!missingSide(link);
  const edit = t(fix ? "linkComplete" : "edit");
  const EditIcon = fix ? Wrench : Pencil;
  return (
    <div
      className={bar ? "card-actions" : "row-actions"}
      role="group"
      aria-label={`${t("actions")} ${link.name}`}
    >
      {bar ? (
        <>
          <Button
            variant="ghost"
            disabled={busy}
            aria-label={`${edit} ${link.name}`}
            onClick={() => act("edit", link)}
          >
            <EditIcon data-icon="inline-start" />
            {edit}
          </Button>
          <Button
            variant="ghost"
            aria-label={`${t("tunnelDetails")} ${link.name}`}
            onClick={() => act("details", link)}
          >
            <Info data-icon="inline-start" />
            {t("detailsShort")}
          </Button>
        </>
      ) : (
        <>
          <LinkSwitch link={link} busy={busy} act={act} />
          <ActionButton
            variant="ghost"
            size="icon"
            label={`${edit} ${link.name}`}
            disabled={busy}
            onClick={() => act("edit", link)}
          >
            <EditIcon />
          </ActionButton>
        </>
      )}
      <ActionMenu
        label={`${t("moreActions")} ${link.name}`}
        title={link.name}
        open={menuOpen}
        onOpenChange={onMenuOpenChange}
        groups={[
          [
            item("details", "tunnelDetails", <Info />),
            item("another", "linkAnother", <CopyPlus />),
            ...(localEnd(link)
              ? [
                  item(
                    "open",
                    "linkOpenHere",
                    <ArrowUpRight className="rtl:-scale-x-100" />,
                  ),
                ]
              : []),
          ],
          busy ? [] : [item("delete", "linkDelete", <Trash2 />, true)],
        ]}
      />
    </div>
  );
}
