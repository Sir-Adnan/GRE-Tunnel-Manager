// Health and protection choices inside a connection or GRE form: whether the
// server checks are on, whether this owner is monitored, fails over and
// notifies, and an optional confirm-or-revert window for the change itself.
import {
  HeartPulse,
  ShieldCheck,
  BellRing,
  Undo2,
  Shuffle,
  TriangleAlert,
} from "lucide-react";
import type { ReactNode } from "react";
import type { Connection } from "@/lib/api";
import { CheckMethod } from "./CheckMethod";
import { Switch } from "@/components/ui/switch";
import { Choice } from "@/components/shared";
import { Button } from "@/components/ui/button";
import { FormSection } from "@/components/FormSection";
import { MetricStrip } from "@/components/MetricStrip";
import { useT } from "@/lib/i18n";
import type { HealthSettings } from "@/features/operations/types";
import { failoverSchedule, type Protection } from "./protection";

function Row({
  icon,
  id,
  title,
  detail,
  checked,
  disabled,
  onChange,
}: {
  icon: ReactNode;
  id: string;
  title: string;
  detail: string;
  checked: boolean;
  disabled?: boolean;
  onChange: (next: boolean) => void;
}) {
  return (
    <label
      className="protect-row"
      htmlFor={id}
      data-disabled={disabled || undefined}
    >
      <span className="protect-icon" aria-hidden>
        {icon}
      </span>
      <span className="min-w-0 flex-1">
        <span className="block text-sm font-medium">{title}</span>
        <span className="block text-xs leading-relaxed text-muted-foreground">
          {detail}
        </span>
      </span>
      <Switch
        id={id}
        checked={checked}
        disabled={disabled}
        onCheckedChange={onChange}
      />
    </label>
  );
}

export function ProtectionFields({
  connection,
  settings,
  conntrackCLI,
  value,
  onChange,
  failoverEligible,
  failoverHint,
  safeMinutes,
  onSafeMinutes,
  onAdvanced,
}: {
  connection?: Connection;
  settings?: HealthSettings;
  conntrackCLI?: boolean;
  value: Protection;
  onChange: (next: Protection) => void;
  /** Kernel forward with two or more destinations (resolved). */
  failoverEligible?: boolean;
  failoverHint?: string;
  safeMinutes?: number;
  onSafeMinutes?: (minutes: number) => void;
  onAdvanced?: () => void;
}) {
  const t = useT();
  const enabled = Boolean(settings?.enabled) || value.enable_health;
  const schedule = failoverSchedule(settings, value, failoverEligible);
  const set = (patch: Partial<Protection>) => onChange({ ...value, ...patch });
  return (
    <FormSection
      className="protect-panel"
      icon={<ShieldCheck />}
      title={t("protectTitle")}
      description={t("protectHelp")}
      action={
        onAdvanced && (
          <Button
            type="button"
            variant="link"
            size="sm"
            className="h-auto shrink-0 p-0"
            onClick={onAdvanced}
          >
            {t("protectAdvanced")}
          </Button>
        )
      }
    >
      {settings && !settings.enabled && (
        <div
          className="protect-callout"
          data-on={value.enable_health || undefined}
        >
          <span className="min-w-0 flex-1">
            <span className="block text-sm font-medium">
              {t("protectHealthOff")}
            </span>
            <span className="block text-xs text-muted-foreground">
              {t("protectHealthOffHelp")}
            </span>
          </span>
          <Switch
            aria-label={t("protectTurnOn")}
            checked={value.enable_health}
            onCheckedChange={(next) => set({ enable_health: next })}
          />
        </div>
      )}
      <div className="protect-rows">
        <Row
          id="protect-monitor"
          icon={<HeartPulse />}
          title={t("protectMonitor")}
          detail={
            settings && !schedule
              ? t("protectMonitorHelp")
                  .replace("{s}", String(settings.interval))
                  .replace("{n}", String(settings.fail_threshold))
              : t("protectMonitorHelpShort")
          }
          checked={value.monitor}
          disabled={!enabled}
          onChange={(monitor) =>
            set({ monitor, failover: monitor && value.failover })
          }
        />
        {connection && value.monitor && (
          <CheckMethod
            connection={connection}
            value={value}
            onChange={onChange}
          />
        )}
        {failoverEligible !== undefined && (
          <Row
            id="protect-failover"
            icon={<Shuffle />}
            title={t("protectFailover")}
            detail={
              failoverHint ||
              t(
                failoverEligible
                  ? "protectFailoverHelp"
                  : "protectFailoverNeeds",
              )
            }
            checked={value.failover && Boolean(failoverEligible)}
            disabled={!enabled || !value.monitor || !failoverEligible}
            onChange={(failover) => set({ failover })}
          />
        )}
        {schedule && (
          <div className="space-y-2 pb-3" role="status">
            <MetricStrip
              label={t("protectFailover")}
              items={[
                {
                  label: t("probeInterval"),
                  value: t("probeSeconds").replace(
                    "{s}",
                    String(schedule.interval),
                  ),
                },
                { label: t("probeFailures"), value: schedule.failures },
                { label: t("probeSuccesses"), value: schedule.successes },
              ]}
            />
            {settings && settings.failback_delay > 0 && (
              <p className="text-xs leading-relaxed text-muted-foreground">
                {t(
                  settings.flap_guard
                    ? "healthDelayAdaptive"
                    : "healthDelayFixed",
                ).replace("{s}", String(settings.failback_delay))}
              </p>
            )}
            {conntrackCLI === false && (
              <p className="flex items-start gap-2 text-xs leading-relaxed">
                <TriangleAlert
                  aria-hidden
                  className="mt-0.5 size-4 shrink-0 text-(--warning-text)"
                />
                {t("protectNoConntrack")}
              </p>
            )}
          </div>
        )}
        <Row
          id="protect-notify"
          icon={<BellRing />}
          title={t("protectNotify")}
          detail={t("protectNotifyHelp")}
          checked={value.notify}
          disabled={!enabled || !value.monitor}
          onChange={(notify) => set({ notify })}
        />
      </div>
      {onSafeMinutes && (
        <div className="protect-safe">
          <span className="protect-icon" aria-hidden>
            {safeMinutes ? <Undo2 /> : <ShieldCheck />}
          </span>
          <div className="min-w-0 flex-1">
            <Choice
              id="safe-minutes"
              label={t("safeApply")}
              help={t("safeApplyHelp")}
              value={String(safeMinutes || 0)}
              choices={[0, 2, 5, 10].map((m) => ({
                value: String(m),
                label: m
                  ? t("safeApplyMinutes").replace("{n}", String(m))
                  : t("safeApplyOff"),
              }))}
              onChange={(next) => onSafeMinutes(Number(next))}
            />
          </div>
        </div>
      )}
    </FormSection>
  );
}
