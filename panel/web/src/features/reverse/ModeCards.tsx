import { useContext, useState } from "react";
import { SlidersHorizontal } from "lucide-react";
import { OptionCards, type OptionTag } from "@/components/OptionCards";
import { Segmented } from "@/components/Segmented";
import { HelpTip } from "@/components/help";
import { Field, FieldLabel } from "@/components/ui/field";
import { Switch } from "@/components/ui/switch";
import { LocaleContext, useT } from "@/lib/i18n";
import type { Preset } from "@/lib/api";
import {
  normalTransport,
  protocolsOf,
  transportLabel,
  transportsOf,
  type Transport,
} from "./engines";
import { transportIcon } from "./icons";

export type Mode = {
  engine: string;
  transport: string;
  protocol: string;
  mux: boolean;
};

const HELP: Record<string, string> = {
  frp: "transportHelp",
  rathole: "ratholeTransportHelp",
  backhaul: "backhaulTransportHelp",
  gost: "gostTransportHelp",
};

/**
 * How the two servers talk: the measured presets of the engine first, every
 * transport it supports under "All transports", then the service protocol the
 * chosen transport can carry. Choosing a transport that a preset describes
 * marks that preset, so the two never disagree.
 */
export function ModeCards({
  mode,
  presets,
  preset,
  onPreset,
  onTransport,
  onProtocol,
  onMux,
  paired = false,
  saved = "",
  fixedProtocol,
}: {
  mode: Mode;
  presets: Preset[];
  /** The preset the current settings match, if any. */
  preset: string | undefined;
  onPreset: (preset: Preset) => void;
  onTransport: (transport: string) => void;
  onProtocol: (protocol: string) => void;
  onMux: (mux: boolean) => void;
  /** Both servers through the hub: offers transports that need it. */
  paired?: boolean;
  /** The transport an edited tunnel has; it stays on offer. */
  saved?: string;
  /** Said instead of the protocol choice where the other end decides it. */
  fixedProtocol?: string;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  // A custom choice opens the list it came from; a preset keeps it folded.
  const [open, setOpen] = useState(!preset);
  const transports = transportsOf(mode.engine, paired, saved);
  const current = normalTransport(mode.engine, mode.transport);
  const tags = (transport: Transport): OptionTag[] => [
    ...(mode.engine === "backhaul" && transport.value === "tcp"
      ? [{ text: t("both") }]
      : []),
    ...(transport.x86Only
      ? [{ text: "x86_64", tone: "warning" as const }]
      : []),
    ...(transport.only === "paired"
      ? [{ text: t("pairedOnly"), tone: "measured" as const }]
      : []),
  ];
  return (
    <div className="flex flex-col gap-4">
      {presets.length > 0 && (
        <OptionCards
          name="reverse-preset"
          label={t("connectionProfile")}
          value={preset}
          columns={3}
          options={presets.map((item) => {
            const transport = transports.find(
              (entry) =>
                entry.value ===
                normalTransport(item.engine, item.transport ?? ""),
            );
            return {
              id: item.id,
              icon: transportIcon(transport?.traits ?? []),
              value: transportLabel(item.engine, item.transport ?? ""),
              title: item.label[locale] || item.label.en,
              help: item.help[locale] || item.help.en,
              tags:
                item.protocol && item.protocol !== "tcp"
                  ? [{ text: t(item.protocol) }]
                  : [],
            };
          })}
          onChange={(id) => {
            const chosen = presets.find((item) => item.id === id);
            if (chosen) onPreset(chosen);
          }}
        />
      )}
      <details
        className="advanced-block"
        open={open}
        onToggle={(event) => setOpen(event.currentTarget.open)}
      >
        <summary>
          <span className="form-section-icon" aria-hidden>
            <SlidersHorizontal />
          </span>
          <span className="min-w-0 flex-1">
            {t("reverseAllTransports")}
            <span className="advanced-summary-value">
              <bdi dir="ltr">{transportLabel(mode.engine, mode.transport)}</bdi>
            </span>
          </span>
        </summary>
        <div className="flex flex-col gap-3">
          <div className="field-label-row">
            <span className="text-sm font-medium">{t("transport")}</span>
            <HelpTip label={`${t("transport")} · ?`}>
              {t(HELP[mode.engine] ?? "transportHelp")}
            </HelpTip>
          </div>
          <OptionCards
            name="reverse-transport"
            label={t("transport")}
            value={current}
            columns={4}
            options={transports.map((transport) => ({
              id: transport.value,
              icon: transportIcon(transport.traits),
              value: transport.label,
              title: transport.traits
                .map((trait) => t(`trait_${trait}`))
                .join(" · "),
              tags: tags(transport),
            }))}
            onChange={onTransport}
          />
          {mode.engine === "frp" && !paired && (
            <Field orientation="horizontal">
              <FieldLabel htmlFor="reverse-mux">{t("mux")}</FieldLabel>
              <Switch
                id="reverse-mux"
                checked={mode.mux}
                onCheckedChange={onMux}
              />
            </Field>
          )}
        </div>
      </details>
      <Field>
        <FieldLabel>{t("protocol")}</FieldLabel>
        {fixedProtocol ? (
          <p className="field-hint">{fixedProtocol}</p>
        ) : (
          <Segmented
            label={t("protocol")}
            value={mode.protocol}
            options={protocolsOf(mode.engine, mode.transport).map((value) => ({
              value,
              label: t(value),
            }))}
            onChange={onProtocol}
            className="self-start"
          />
        )}
      </Field>
    </div>
  );
}
