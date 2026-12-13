import {
  CircleCheck,
  Gauge,
  Ruler,
  ShieldCheck,
  TriangleAlert,
} from "lucide-react";
import type { ReactNode } from "react";
import { HelpTip } from "@/components/help";
import { OptionCards } from "@/components/OptionCards";
import { Button } from "@/components/ui/button";
import { Field, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useFieldError } from "@/lib/field-errors";
import { useT } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import {
  BEST_BAND,
  MIN_MTU,
  mtuPercent,
  mtuPresetOf,
  mtuPresets,
  mtuZone,
  type MtuPresetId,
} from "./mtu";

const ICONS: Record<MtuPresetId, ReactNode> = {
  recommended: <CircleCheck />,
  safe: <ShieldCheck />,
  maximum: <Gauge />,
  compatible: <Ruler />,
};

/**
 * The GRE MTU field of every form: measured presets as cards (a native radio
 * group, so arrow keys move between them), a custom value, a scale with the
 * best measured band and a note on where the value sits. The custom input
 * keeps `id`, so form errors and labels still find the field.
 */
export function MtuPicker({
  id,
  value,
  max,
  onChange,
  current,
  measured,
  error,
  disabled,
  titled,
  className,
}: {
  id: string;
  value: number;
  /** The largest MTU accepted for this link (IPv4, IPv6 or GRE over UDP). */
  max: number;
  onChange: (mtu: number) => void;
  /** The tunnel's MTU now, marked on its card when editing. */
  current?: number;
  /** A path MTU from the health test, offered as a one-click choice. */
  measured?: number;
  error?: string;
  disabled?: boolean;
  /** A heading already names the field (MtuSection): the label is for screen readers only. */
  titled?: boolean;
  /** For example sm:col-span-2 inside a two-column field group. */
  className?: string;
}) {
  const t = useT();
  const formError = useFieldError(id);
  const message = error || formError;
  const presets = mtuPresets(max);
  const chosen = mtuPresetOf(value, max);
  const zone = mtuZone(value, max);
  const usable =
    measured !== undefined && measured >= MIN_MTU && measured <= max;
  const band = {
    start: mtuPercent(BEST_BAND.from, max),
    end: mtuPercent(BEST_BAND.to, max),
  };
  const noteId = `${id}-note`;
  return (
    <Field
      data-invalid={message ? true : undefined}
      data-inline-error
      className={cn("mtu-picker", className)}
    >
      {!titled && (
        <div className="field-label-row">
          <FieldLabel htmlFor={id}>{t("mtu")}</FieldLabel>
          <HelpTip label={`${t("mtu")} · ?`}>{t("mtuHelp")}</HelpTip>
        </div>
      )}
      <OptionCards
        name={`${id}-preset`}
        label={t("mtuPresets")}
        value={chosen || undefined}
        disabled={disabled}
        options={presets.map((preset) => ({
          id: preset.id,
          icon: ICONS[preset.id],
          value: String(preset.mtu),
          title: t(`mtuPreset_${preset.id}`),
          help: t(`mtuPresetHelp_${preset.id}`),
          tags: [
            ...(current === preset.mtu ? [{ text: t("mtuCurrent") }] : []),
            ...(usable && measured === preset.mtu
              ? [{ text: t("mtuMeasured"), tone: "measured" as const }]
              : []),
          ],
        }))}
        onChange={(next) => {
          const preset = presets.find((item) => item.id === next);
          if (preset) onChange(preset.mtu);
        }}
      />
      <div className="mtu-tune">
        <div className="mtu-custom">
          <label className="mtu-custom-label" htmlFor={id}>
            {t("mtuCustom")}
          </label>
          {/* Number and unit read left to right in both languages. */}
          <div
            className="mtu-custom-input"
            dir="ltr"
            data-custom={!chosen || undefined}
          >
            <Input
              id={id}
              type="number"
              inputMode="numeric"
              dir="ltr"
              min={MIN_MTU}
              max={max}
              step={1}
              required
              disabled={disabled}
              value={Number.isFinite(value) && value > 0 ? value : ""}
              aria-invalid={message ? true : undefined}
              aria-describedby={noteId}
              onChange={(event) => onChange(Number(event.target.value))}
            />
            <span className="mtu-custom-unit" aria-hidden>
              {t("mtuBytes")}
            </span>
          </div>
          {usable && measured !== value && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={disabled}
              onClick={() => onChange(measured)}
            >
              <Ruler data-icon="inline-start" />
              {t("mtuUseMeasured").replace("{mtu}", String(measured))}
            </Button>
          )}
        </div>
        <div className="mtu-scale" aria-hidden data-zone={zone}>
          <div className="mtu-scale-track">
            <span
              className="mtu-scale-band"
              style={{
                insetInlineStart: `${band.start}%`,
                inlineSize: `${band.end - band.start}%`,
              }}
            />
            {zone !== "invalid" && (
              <span
                className="mtu-scale-marker"
                style={{ insetInlineStart: `${mtuPercent(value, max)}%` }}
              />
            )}
          </div>
          <div className="mtu-scale-labels">
            <bdi dir="ltr">{MIN_MTU}</bdi>
            <span>
              {t("mtuBand")
                .replace("{from}", String(BEST_BAND.from))
                .replace("{to}", String(BEST_BAND.to))}
            </span>
            <bdi dir="ltr">{max}</bdi>
          </div>
        </div>
      </div>
      <p
        id={noteId}
        className="mtu-note"
        data-zone={message ? "invalid" : zone}
        role={message ? "alert" : undefined}
      >
        {message ? (
          <>
            <TriangleAlert aria-hidden />
            <span>{message}</span>
          </>
        ) : zone === "invalid" ? (
          <span>{t("greMtuRange").replace("{max}", String(max))}</span>
        ) : (
          <>
            {zone === "band" ? (
              <CircleCheck aria-hidden />
            ) : (
              <TriangleAlert aria-hidden />
            )}
            <span>{t(`mtuZone_${zone}`)}</span>
          </>
        )}
      </p>
    </Field>
  );
}
