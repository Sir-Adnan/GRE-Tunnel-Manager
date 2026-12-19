import type { Connection } from "@/lib/api";
import { useT } from "@/lib/i18n";
import { Button } from "@/components/ui/button";

export function MaintenanceNote({
  value,
  restore,
}: {
  value: Connection;
  restore?: () => void;
}) {
  const t = useT();
  const off = value.targets.some((target) => target.maintenance === "off");
  const draining = value.targets.some(
    (target) => target.maintenance === "drain",
  );
  if (!off && !draining) return null;
  return (
    <div
      className="grid gap-2 rounded-xl border bg-muted/40 p-3 text-xs leading-relaxed"
      role="status"
    >
      {draining && <p>{t("targetDrainHelp")}</p>}
      {off && (
        <p className="font-semibold text-(--destructive-text)">
          {t("targetStopHelp")}
        </p>
      )}
      {restore && (
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="justify-self-start"
          onClick={restore}
        >
          {t("targetRestoreAll")}
        </Button>
      )}
    </div>
  );
}
