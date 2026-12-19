import { useContext } from "react";
import { TimerReset } from "lucide-react";
import { Switch } from "@/components/ui/switch";
import { TextField } from "@/components/shared";
import { MetricStrip } from "@/components/MetricStrip";
import { LocaleContext, useT } from "@/lib/i18n";
import type { HealthSettings } from "../operations/types";
import { duration } from "./format";
import { recoverySteps, validFailback } from "./failback";

export function FailbackFields({
  settings,
  onChange,
}: {
  settings: HealthSettings;
  onChange: (next: HealthSettings) => void;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const enabled = settings.failback_delay !== 0;
  const steps = recoverySteps(settings);
  return (
    <div className="space-y-3 rounded-xl border bg-muted/20 p-3 sm:p-4">
      <label className="flex min-h-11 cursor-pointer items-center gap-3">
        <TimerReset aria-hidden className="size-5 shrink-0 text-primary-text" />
        <span className="min-w-0 flex-1">
          <span className="block text-sm font-semibold">
            {t("healthDelay")}
          </span>
          <span className="block text-xs leading-relaxed text-muted-foreground">
            {t("healthDelayHelp")}
          </span>
        </span>
        <Switch
          id="health-failback"
          checked={enabled}
          onCheckedChange={(on) =>
            onChange({
              ...settings,
              failback_delay: on ? 60 : 0,
              flap_guard: false,
            })
          }
        />
      </label>
      {enabled && (
        <>
          <TextField
            id="health-failback-delay"
            type="number"
            dir="ltr"
            inputMode="numeric"
            min={1}
            max={900}
            label={t("healthDelaySeconds")}
            aria-invalid={!validFailback(settings)}
            required
            value={
              Number.isNaN(settings.failback_delay)
                ? ""
                : String(settings.failback_delay)
            }
            error={validFailback(settings) ? undefined : t("healthDelayRange")}
            onChange={(event) =>
              onChange({
                ...settings,
                failback_delay: event.target.valueAsNumber || Number.NaN,
              })
            }
          />
          <label className="flex min-h-11 cursor-pointer items-center gap-3 border-t pt-3">
            <span className="min-w-0 flex-1">
              <span className="block text-sm font-medium">
                {t("healthFlapGuard")}
              </span>
              <span className="block text-xs leading-relaxed text-muted-foreground">
                {t("healthFlapHelp")}
              </span>
            </span>
            <Switch
              id="health-flap-guard"
              checked={settings.flap_guard}
              onCheckedChange={(on) =>
                onChange({ ...settings, flap_guard: on })
              }
            />
          </label>
          {settings.flap_guard && validFailback(settings) && (
            <div role="status">
              <MetricStrip
                label={t("healthFlapGuard")}
                items={[
                  {
                    label: t("healthFirstOutage"),
                    value: duration(steps[0], locale),
                  },
                  {
                    label: t("healthSecondOutage"),
                    value: duration(steps[1], locale),
                  },
                  {
                    label: t("healthThirdOutage"),
                    value: duration(steps[2], locale),
                  },
                ]}
              />
            </div>
          )}
          <p className="text-xs leading-relaxed text-muted-foreground">
            {t("healthLastResort")}
          </p>
        </>
      )}
    </div>
  );
}
