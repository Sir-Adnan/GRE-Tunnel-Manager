import { ShieldCheck, CirclePause, CirclePlay, Hourglass } from "lucide-react";
import type { Target } from "@/lib/api";
import { useT } from "@/lib/i18n";
import type { MenuAction } from "@/components/ActionMenu";

export function useMaintenanceActions(
  target: Target,
  change: (t: Target) => void,
  enabled: boolean,
  pause: boolean,
  roles: boolean,
) {
  const t = useT();
  const items: MenuAction[] = [];
  const set = (maintenance: Target["maintenance"]) =>
    change({ ...target, maintenance, return_at: undefined });
  if (roles || target.backup)
    items.push({
      id: "backup",
      label: t(target.backup ? "nftMakePrimary" : "nftMakeBackup"),
      icon: <ShieldCheck />,
      onSelect: () =>
        change({ ...target, backup: target.backup ? undefined : true }),
    });
  if (target.maintenance)
    items.push({
      id: "resume",
      label: t("targetResume"),
      icon: <CirclePlay />,
      onSelect: () => set(undefined),
    });
  if (enabled && target.maintenance !== "drain")
    items.push({
      id: "drain",
      label: t("targetDrainAction"),
      icon: <Hourglass />,
      onSelect: () => set("drain"),
    });
  if (enabled && pause && target.maintenance !== "off")
    items.push({
      id: "pause",
      label: t("targetStopAction"),
      icon: <CirclePause />,
      destructive: true,
      onSelect: () => set("off"),
    });
  return items;
}
