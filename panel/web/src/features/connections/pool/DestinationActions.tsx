import { useContext } from "react";
import { Hourglass, CirclePause, CirclePlay, RotateCcw } from "lucide-react";
import { ActionMenu, type MenuAction } from "@/components/ActionMenu";
import { useT } from "@/lib/i18n";
import type { Connection } from "@/lib/api";
import { address } from "./analysis";
import { PoolActions } from "./actions";
import { eligible, type Kind } from "./plan";

export function DestinationActions({
  row,
  index,
  close,
}: {
  row: Connection;
  index: number;
  close?: () => void;
}) {
  const choose = useContext(PoolActions),
    t = useT();
  if (!choose) return null;
  const support = eligible(row),
    target = row.targets[index - 1];
  if (!target || row.resolved?.length) return null;
  const name = address(target);
  const items: MenuAction[] = [];
  const add = (
    kind: Kind,
    label: string,
    icon: MenuAction["icon"],
    destructive = false,
  ) =>
    items.push({
      id: kind,
      label: t(label),
      icon,
      destructive,
      onSelect: () => {
        close?.();
        choose({ row, index, kind });
      },
    });
  if (support.maintain) {
    if (target.maintenance) add("resume", "targetResume", <CirclePlay />);
    if (
      target.maintenance ||
      row.targets.filter((v) => !v.maintenance).length > 1
    ) {
      if (target.maintenance !== "drain")
        add("drain", "targetDrainAction", <Hourglass />);
      if (support.pause && target.maintenance !== "off")
        add("off", "targetStopAction", <CirclePause />, true);
    }
  }
  if (support.reset) add("reset", "paReset", <RotateCcw />, true);
  if (!items.length) return null;
  return (
    <ActionMenu
      title={name}
      label={t("moreActions") + " " + name}
      groups={[items]}
    />
  );
}
