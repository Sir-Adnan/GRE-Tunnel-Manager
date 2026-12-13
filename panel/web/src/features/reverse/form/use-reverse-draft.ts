// The form's state and the rules that keep its settings in step: an engine
// starts on its best preset, and a transport keeps a protocol it can carry.
import { useState } from "react";
import type { Preset } from "@/lib/api";
import {
  engineDefaults,
  presetSetsProtocol,
  protocolFor,
  type ReverseEngine,
} from "../engines";
import type { PeerCode } from "../peer-code";
import type { ReverseValue } from "./draft";

export type ChangeReverse = <K extends keyof ReverseValue>(
  key: K,
  value: ReverseValue[K],
) => void;

export function useReverseDraft(
  start: () => ReverseValue,
  presets: Preset[],
  /** An edit: the engine it was saved with keeps its saved way to talk. */
  saved?: ReverseValue,
) {
  const [value, setValue] = useState(start);
  const [baseline] = useState(value);
  const change: ChangeReverse = (key, next) =>
    setValue((current) => ({ ...current, [key]: next }));

  function chooseEngine(engine: ReverseEngine) {
    if (saved && engine === saved.engine) {
      const { transport, mux, protocol } = saved;
      setValue((current) => ({
        ...current,
        engine,
        transport,
        mux,
        protocol,
      }));
      return;
    }
    const defaults = engineDefaults(engine);
    // Start each engine on its first preset, the measured best.
    const first = presets.find((p) => p.engine === engine);
    const transport = first?.transport ?? defaults.transport;
    setValue((current) => ({
      ...current,
      engine,
      transport,
      mux: first?.mux ?? defaults.mux,
      protocol: protocolFor(
        engine,
        transport,
        first && presetSetsProtocol(presets, first) && !saved
          ? (first.protocol ?? current.protocol)
          : current.protocol,
      ),
    }));
  }
  function choosePreset(chosen: Preset) {
    const own = presets.filter((p) => p.engine === value.engine);
    setValue((current) => {
      const transport = chosen.transport ?? current.transport;
      return {
        ...current,
        transport,
        mux: chosen.mux ?? current.mux,
        protocol: protocolFor(
          current.engine,
          transport,
          presetSetsProtocol(own, chosen)
            ? (chosen.protocol ?? current.protocol)
            : current.protocol,
        ),
      };
    });
  }
  function chooseTransport(transport: string) {
    setValue((current) => ({
      ...current,
      transport,
      protocol: protocolFor(current.engine, transport, current.protocol),
    }));
  }
  /** The other server's code fills everything; only this end's own part stays. */
  function applyCode({ role, name, ...code }: PeerCode) {
    setValue((current) => ({
      ...current,
      ...code,
      engine: code.engine as ReverseEngine,
      protocol: protocolFor(
        code.engine,
        code.transport,
        code.protocol ?? current.protocol,
      ),
      // An edited tunnel keeps its name and its side of the link.
      ...(saved ? {} : { role, name: name ?? current.name }),
    }));
  }
  return {
    value,
    baseline,
    change,
    chooseEngine,
    choosePreset,
    chooseTransport,
    applyCode,
  };
}
