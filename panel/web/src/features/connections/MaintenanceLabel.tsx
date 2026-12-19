import { useT } from "@/lib/i18n";
import type { Target } from "@/lib/api";

export function MaintenanceLabel({
  target,
  separator = false,
}: {
  target: Target;
  separator?: boolean;
}) {
  const t = useT();
  if (!target.maintenance && !target.backup) return null;
  return (
    <strong
      className={
        target.maintenance === "off"
          ? "text-(--destructive-text)"
          : "text-(--warning-text)"
      }
    >
      {target.backup && t("backupTarget")}
      {target.backup && target.maintenance && " · "}
      {target.maintenance &&
        t(target.maintenance === "off" ? "targetStopped" : "targetDraining")}
      {separator && " · "}
    </strong>
  );
}
