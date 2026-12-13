import { Cable } from "lucide-react";
import { useT } from "@/lib/i18n";
import { engineName } from "@/lib/format";
import { OptionCards } from "@/components/OptionCards";
import { ModeCards } from "@/features/reverse/ModeCards";
import {
  matchingPreset,
  presetSetsProtocol,
  protocolFor,
} from "@/features/reverse/engines";
import { ENGINE_ICONS } from "@/features/reverse/icons";
import {
  PAIR_KINDS,
  REVERSE_PAIR_VERSION,
  missingOn,
  outdatedFor,
  pairPresets,
  type PairKind,
} from "./pair-model";
import type { PairMode } from "./use-pair-mode";
import type { Preset } from "@/lib/api";
import type { Node } from "./types";

/** Method cards: GRE and every reverse engine, marked for these servers. */
export function PairMethodCards({
  name,
  value,
  kinds = PAIR_KINDS,
  servers,
  onChange,
}: {
  name: string;
  value: PairKind;
  /** The methods offered; all of them by default. */
  kinds?: PairKind[];
  servers: (Node | undefined)[];
  onChange: (kind: PairKind) => void;
}) {
  const t = useT();
  return (
    <OptionCards
      name={name}
      label={t("pairMethod")}
      value={value}
      columns={kinds.length > 4 ? 3 : 4}
      options={kinds.map((kind) => {
        const old = outdatedFor(kind, servers);
        const absent = missingOn(kind, servers);
        return {
          id: kind,
          icon:
            kind === "gre" ? (
              <Cable />
            ) : (
              ENGINE_ICONS[kind as keyof typeof ENGINE_ICONS]
            ),
          title: kind === "gre" ? "GRE" : engineName(kind),
          help: t(kind === "gre" ? "pairGRECard" : `reverseEngineHelp_${kind}`),
          disabled: old.length > 0,
          tags: [
            ...(old.length
              ? [
                  {
                    text: `Agent ${REVERSE_PAIR_VERSION}+`,
                    tone: "warning" as const,
                  },
                ]
              : []),
            ...(!old.length && absent.length
              ? [{ text: t("pairAutoInstall") }]
              : []),
          ],
        };
      })}
      onChange={onChange}
    />
  );
}

/** Presets, transports and protocol of the chosen reverse engine. */
export function PairModeCards({
  mode,
  presets,
  onChange,
}: {
  mode: PairMode;
  presets: Preset[];
  onChange: (update: (m: PairMode) => PairMode) => void;
}) {
  const enginePresets = pairPresets(presets, mode.engine);
  return (
    <ModeCards
      key={mode.engine}
      paired
      mode={mode}
      presets={enginePresets}
      preset={matchingPreset(enginePresets, mode)?.id}
      onPreset={(chosen) =>
        onChange((m) => {
          const transport = chosen.transport ?? m.transport;
          return {
            ...m,
            transport,
            protocol: protocolFor(
              m.engine,
              transport,
              presetSetsProtocol(enginePresets, chosen)
                ? (chosen.protocol ?? m.protocol)
                : m.protocol,
            ),
          };
        })
      }
      onTransport={(transport) =>
        onChange((m) => ({
          ...m,
          transport,
          protocol: protocolFor(m.engine, transport, m.protocol),
        }))
      }
      onProtocol={(protocol) => onChange((m) => ({ ...m, protocol }))}
      onMux={() => undefined}
    />
  );
}
