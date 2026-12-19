import { ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import type { Connection } from "@/lib/api";
import { useT } from "@/lib/i18n";

export function PoolRoles({
  value,
  clear,
  automatic,
}: {
  value: Connection;
  clear?: () => void;
  automatic?: boolean;
}) {
  const t = useT();
  const backup = value.targets.filter((item) => item.backup);
  if (!backup.length) return null;
  const primary = value.targets.filter((item) => !item.backup);
  const available = (group: Connection["targets"]) =>
    group.filter((item) => !item.maintenance).length;
  const message = !primary.length
    ? "nftPrimaryRequired"
    : !available(backup)
      ? "nftNoSpare"
      : !available(primary)
        ? "nftBackupOnly"
        : automatic === false
          ? "nftManual"
          : automatic
            ? "nftAutomatic"
            : "nftBackupHelp";
  return (
    <div
      className="spread-note"
      data-affinity={
        message === "nftBackupHelp" || message === "nftAutomatic" || undefined
      }
      role="status"
    >
      <ShieldCheck aria-hidden />
      <div className="min-w-0">
        <p className="flex flex-wrap gap-x-4 gap-y-1 text-sm font-semibold">
          <span>
            {t("primaryTarget")} · {primary.length}
          </span>
          <span>
            {t("backupTarget")} · {backup.length}
          </span>
        </p>
        <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
          {t(message)}
        </p>
        {clear && (
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="mt-2 h-auto min-h-10 max-w-full whitespace-normal"
            onClick={clear}
          >
            {t("nftResetRoles")}
          </Button>
        )}
      </div>
    </div>
  );
}
