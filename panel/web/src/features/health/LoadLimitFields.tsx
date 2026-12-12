// When the server's own load counts as high: one limit per resource and how
// long its average has to stay there (panel/internal/health/load.go).
import { TextField } from "@/components/shared";
import type { LoadLimits } from "@/features/operations/types";
import { useT } from "@/lib/i18n";
import { loadLimitKeys, loadLimitValid } from "./load-limits";

export function LoadLimitFields({
  limits,
  onChange,
}: {
  limits: LoadLimits;
  onChange: (next: LoadLimits) => void;
}) {
  const t = useT();
  return (
    <section className="failover-settings" aria-labelledby="load-title">
      <div className="flex flex-col gap-1">
        <h3 id="load-title" className="text-sm font-semibold">
          {t("loadSection")}
        </h3>
        <p className="text-xs leading-relaxed text-muted-foreground">
          {t("loadHelp")}
        </p>
      </div>
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
        {loadLimitKeys.map((key) => (
          <TextField
            key={key}
            id={`load-${key}`}
            label={
              key === "minutes" ? t("loadMinutes") : `${t(`load_${key}`)} (%)`
            }
            type="number"
            inputMode="numeric"
            min={key === "minutes" ? 2 : 0}
            max={key === "minutes" ? 60 : 99}
            dir="ltr"
            value={String(limits[key])}
            aria-invalid={!loadLimitValid(key, limits[key])}
            onChange={(event) =>
              onChange({ ...limits, [key]: Number(event.target.value) })
            }
          />
        ))}
      </div>
    </section>
  );
}
