import { useState } from "react";
import {
  engineDefaults,
  isReverseEngine,
  presetSetsProtocol,
  protocolFor,
  transportsOf,
} from "@/features/reverse/engines";
import { pairPresets, type PairKind } from "./pair-model";
import type { Preset } from "@/lib/api";

/** What the scenario guide or the Tunnel Lab hands over. */
export type PairStart = {
  kind?: string;
  preset?: string;
  protocol?: string;
  /** Wins over the preset's transport. */
  transport?: string;
  /** The exit and the control port the Tunnel Lab measured with. */
  destination?: string;
  controlPort?: number;
};

export type PairMode = {
  kind: PairKind;
  engine: string;
  transport: string;
  mux: boolean;
  protocol: string;
};

/**
 * The method of a hub-made tunnel and, for reverse engines, how the servers
 * talk. Shared by the two-server form and the hub's several-exit dialog.
 */
export function usePairMode(presets: Preset[], start?: PairStart) {
  const [mode, setMode] = useState<PairMode>(() => {
    const kind: PairKind =
      start?.kind === "gre" || isReverseEngine(start?.kind ?? "")
        ? (start!.kind as PairKind)
        : "gre";
    const engine = kind === "gre" ? "backhaul" : kind;
    const choices = pairPresets(presets, engine);
    const preset = choices.find((p) => p.id === start?.preset) ?? choices[0];
    const asked = transportsOf(engine, true).find(
      (item) => item.value === start?.transport,
    );
    const transport =
      asked?.value ?? preset?.transport ?? engineDefaults(engine).transport;
    return {
      kind,
      engine,
      transport,
      mux: true,
      protocol: protocolFor(
        engine,
        transport,
        start?.protocol ?? preset?.protocol ?? "tcp",
      ),
    };
  });
  function chooseKind(kind: PairKind) {
    if (kind === "gre") return setMode((m) => ({ ...m, kind }));
    const first = pairPresets(presets, kind)[0];
    const transport = first?.transport ?? engineDefaults(kind).transport;
    setMode((m) => ({
      ...m,
      kind,
      engine: kind,
      transport,
      protocol: protocolFor(
        kind,
        transport,
        first && presetSetsProtocol(presets, first)
          ? (first.protocol ?? m.protocol)
          : m.protocol,
      ),
    }));
  }
  return { mode, setMode, chooseKind };
}
