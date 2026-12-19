// The connection being written: its values, what the person chose even when
// the current engine cannot do it, and each engine's own settings, so trying
// another engine and coming back loses nothing.
import { useState } from "react";
import type { Connection, Inventory, Preset, Target } from "@/lib/api";
import { creationOptions } from "@/lib/creation-defaults";
import { isKernel } from "@/lib/kernel-engines";
import { parseSpans, targetPorts } from "@/lib/ports";
import {
  fitBind,
  fitStrategy,
  intentOf,
  moveToEngine,
  type EngineSettings,
  type Intent,
} from "./engine-change";

/** A new connection listens on every local address, so servers with extra IPs work on each. */
const blank = (engine: string): Connection => ({
  id: "",
  name: "",
  engine,
  protocol: "tcp",
  bind: "0.0.0.0",
  ports: "",
  strategy: "single",
  enabled: true,
  snat: "masquerade",
  interface: "any",
  targets: [{ ip: "", port: 443, weight: 1 }],
  options: creationOptions(engine),
  revision: "",
  port_mode: "",
});

/** A saved range shows its mapping as "same" or "map" when every destination agrees. */
function editMapping(c: Connection): Connection {
  const next = structuredClone(c);
  delete next.resolved;
  if (!c.ports.includes("-")) return next;
  const specs = new Set(c.targets.map(targetPorts));
  if (specs.size !== 1) return next;
  const spec = [...specs][0];
  if (spec === c.ports) next.port_mode = "same";
  else if (spec.includes("-")) {
    next.port_mode = "map";
    next.remote_ports = spec;
  }
  return next;
}

type Draft = {
  value: Connection;
  intent: Intent;
  /** Settings of engines used earlier in this form. */
  saved: Record<string, EngineSettings>;
};

const isIntent = (key: string): key is keyof Intent =>
  key === "protocol" || key === "strategy" || key === "bind";

export function useConnectionDraft({
  inventory,
  engine,
  original,
  copy,
}: {
  inventory: Inventory;
  engine: string;
  original?: Connection;
  /** A connection to duplicate as a new one. */
  copy?: Connection;
}) {
  const [draft, setDraft] = useState<Draft>(() => {
    const value = original
      ? editMapping(original)
      : copy
        ? {
            ...editMapping(copy),
            targets: editMapping(copy).targets.map((t) => ({
              ...t,
              return_at: undefined,
            })),
            destination_group: undefined,
            drain_window: undefined,
            id: "",
            revision: "",
            status: undefined,
          }
        : blank(engine);
    return { value, intent: intentOf(value), saved: {} };
  });
  const { value } = draft;
  // Where the draft started, to say what another engine changes.
  const [start] = useState(value);
  // Several ports or a range keep their numbers until the person picks a mapping.
  const [modeTouched, setModeTouched] = useState(Boolean(original));
  const [preset, setPreset] = useState("custom");
  const [advancedTab, setAdvancedTab] = useState("limits");
  const capabilityOf = (id: string) =>
    inventory.capabilities.find((item) => item.id === id)!;
  const capability = capabilityOf(value.engine);
  const installed = inventory.components.find(
    (item) => item.id === value.engine,
  )?.installed;

  /** Changes values; protocol, method and address also become the person's choice. */
  function change(update: (current: Connection) => Partial<Connection>) {
    setDraft((current) => {
      const next = update(current.value);
      const chosen = Object.fromEntries(
        Object.entries(next).filter(([key]) => isIntent(key)),
      );
      return {
        ...current,
        intent: { ...current.intent, ...chosen },
        value: { ...current.value, ...next },
      };
    });
  }
  function patch<K extends keyof Connection>(key: K, next: Connection[K]) {
    if (key === "targets") return setTargets(next as Target[]);
    if (key === "port_mode") setModeTouched(true);
    if (["options", "protocol", "strategy", "routing"].includes(key))
      setPreset("custom");
    change((current) => {
      if (key === "snat" && next === "preserve")
        return { snat: "preserve", snat_pool: undefined };
      if (key === "sticky_seconds" && next == null)
        return { sticky_seconds: undefined, sticky_capacity: undefined };
      if (key === "ports" && !modeTouched) {
        const { spans } = parseSpans(String(next), isKernel(current.engine));
        const several = spans.length > 1 || spans.some((s) => s.last > s.first);
        return {
          ports: String(next),
          port_mode: several && !current.destination_group ? "same" : "",
        };
      }
      if (
        key === "strategy" &&
        next === "failover" &&
        current.options.check_mode === "off"
      )
        return {
          strategy: "failover",
          options: { ...current.options, check_mode: "tcp" },
        };
      if (
        key === "strategy" &&
        current.sticky_seconds != null &&
        !["random", "roundrobin"].includes(String(next))
      )
        return {
          strategy: String(next),
          sticky_seconds: undefined,
          sticky_capacity: undefined,
        };
      return { [key]: next };
    });
  }
  /** New destinations: the method and the kernel address follow their number and family. */
  function setTargets(next: Target[]) {
    const limit = inventory.presets?.find((p) => p.id === preset)?.max_targets;
    if (limit && next.length > limit) setPreset("custom");
    setDraft(({ value, intent, saved }) => ({
      intent,
      saved,
      value: {
        ...value,
        targets: next,
        sticky_capacity: next.length > 1 ? value.sticky_capacity : undefined,
        sticky_seconds: next.length > 1 ? value.sticky_seconds : undefined,
        strategy: fitStrategy(
          value.strategy === "single" ? intent.strategy : value.strategy,
          next.length,
          capabilityOf(value.engine),
        ),
        bind: fitBind(intent.bind, value.engine, next),
      },
    }));
  }
  function addTarget() {
    setTargets([
      ...value.targets,
      { ip: "", port: value.targets[0].port, weight: 1 },
    ]);
  }
  /** Moves a destination (its order is its priority for failover). */
  function moveTargets(order: number[]) {
    change((current) => ({ targets: order.map((i) => current.targets[i]) }));
  }
  function applyPreset(profile: Preset | undefined) {
    setPreset(profile?.id || "custom");
    if (!profile) return;
    setDraft(({ value, intent, saved }) => {
      const strategy = profile.strategy || intent.strategy;
      const protocol = profile.protocol || value.protocol;
      return {
        saved,
        intent: { ...intent, strategy, protocol },
        value: {
          ...value,
          protocol,
          strategy: fitStrategy(
            strategy,
            value.targets.length,
            capabilityOf(value.engine),
          ),
          sticky_seconds: undefined,
          sticky_capacity: undefined,
          options: { ...creationOptions(value.engine), ...profile.options },
          routing: undefined,
        },
      };
    });
  }
  function resetDefaults() {
    setPreset("defaults");
    setDraft(({ value, intent, saved }) => {
      const strategy = value.engine === "haproxy" ? "leastconn" : "single";
      return {
        saved,
        intent: { ...intent, strategy },
        value: {
          ...value,
          sticky_seconds: undefined,
          sticky_capacity: undefined,
          options: creationOptions(value.engine),
          routing: undefined,
          strategy: fitStrategy(
            strategy,
            value.targets.length,
            capabilityOf(value.engine),
          ),
        },
      };
    });
  }
  /** Another engine for the same connection; see engine-change.ts for what stays. */
  function changeEngine(next: string) {
    if (next === value.engine) return;
    setPreset("custom");
    setDraft(({ value, intent, saved }) => {
      const kept = {
        ...saved,
        [value.engine]: {
          options: value.options,
          routing: value.routing,
          snat_pool: value.snat_pool,
          sticky_seconds: value.sticky_seconds,
          sticky_capacity: value.sticky_capacity,
        },
      };
      return {
        intent,
        saved: kept,
        value: moveToEngine(value, capabilityOf(next), {
          intent,
          saved: kept[next],
          defaults: creationOptions(next),
          existing: Boolean(original || copy),
        }),
      };
    });
  }
  /** "198.51.100.20:8443" typed as an address fills the port too. */
  function parseCombinedIP(index: number, input: string) {
    const match =
      input.match(/^\[([^\]]+)\]:(\d+)$/) ||
      input.match(/^(\d+\.\d+\.\d+\.\d+):(\d+)$/);
    const typed = match
      ? { ip: match[1], port: Number(match[2]), port_last: undefined }
      : { ip: input };
    setTargets(
      value.targets.map((item, i) =>
        i === index ? { ...item, ...typed } : item,
      ),
    );
  }

  return {
    value,
    /** The saved or copied connection as it was opened; undefined for a blank one. */
    original,
    start: original || copy ? start : undefined,
    patch,
    setTargets,
    addTarget,
    moveTargets,
    changeEngine,
    preset,
    applyPreset,
    resetDefaults,
    parseCombinedIP,
    advancedTab,
    setAdvancedTab,
    capability,
    supportsHashKey:
      inventory.components.some(
        (c) => c.id === "haproxy" && c.installed && c.version?.startsWith("3."),
      ) && capability.options.some((o) => o.key === "hash_key"),
    installed,
    // Every address first, then this server's addresses (additional IPs included).
    bindSuggestions: [
      ...new Set([
        value.targets.some((t) => t.ip.includes(":")) ? "::" : "0.0.0.0",
        ...inventory.host.addresses,
      ]),
    ],
    dirty: JSON.stringify(value) !== JSON.stringify(start),
  };
}
export type ConnectionDraft = ReturnType<typeof useConnectionDraft>;
