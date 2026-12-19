// A reverse tunnel in the form: where it starts (new, a copy, or a saved one),
// what an edit changes and whether the other server must follow. Pure
// functions (relative imports only), so node tests import it directly.
import {
  engineDefaults,
  holdsPublicPort,
  isReverseEngine,
  normalTransport,
  preferredEngine,
  protocolFor,
  targetOn,
  transportLabel,
  type ReverseEngine,
} from "../engines.ts";

export type ReverseValue = {
  engine: ReverseEngine;
  name: string;
  role: string;
  host: string;
  control: number;
  /** 0 while an edited destination does not know it. */
  public: number;
  local_ip: string;
  local_port: number;
  protocol: string;
  transport: string;
  mux: boolean;
  wire?: string;
  metrics_port?: number;
  /** Empty in an edit: the saved token stays. */
  token: string;
  group: string;
  key: string;
  certificate: string;
  internal: number;
};

/** GET reverse/settings: a saved tunnel without its token and keys. */
export type SavedReverse = {
  id: string;
  revision: string;
  settings: ReverseValue;
  /** What this end's configuration does not hold. */
  unknown?: string[];
  /** Changed by hand or written by an older release. */
  custom?: boolean;
};

/** What the scenario wizard hands over: an engine, a preset, a protocol. */
export type ReverseStart = {
  engine?: string;
  preset?: string;
  protocol?: string;
};

type PresetLike = {
  id: string;
  engine: string;
  transport?: string;
  protocol?: string;
  mux?: boolean;
};

export function newReverse(
  start: ReverseStart | undefined,
  {
    installed,
    presets,
    address,
    token,
  }: {
    installed: Set<string>;
    presets: PresetLike[];
    /** This server's own address. */
    address: string;
    token: string;
  },
): ReverseValue {
  const engine =
    start?.engine && isReverseEngine(start.engine)
      ? start.engine
      : preferredEngine(installed);
  const preset = presets.find(
    (p) => p.id === start?.preset && p.engine === engine,
  );
  const defaults = engineDefaults(engine);
  const transport = preset?.transport ?? defaults.transport;
  return {
    engine,
    name: "",
    role: "entrance",
    host: address,
    control: 7000,
    public: 443,
    local_ip: "127.0.0.1",
    local_port: 443,
    protocol: protocolFor(
      engine,
      transport,
      start?.protocol ?? preset?.protocol ?? defaults.protocol,
    ),
    transport,
    mux: preset?.mux ?? defaults.mux,
    token,
    group: "tunnel",
    key: "",
    certificate: "",
    internal: 7001,
  };
}

/** A saved tunnel as the form shows it: what this end does not know is empty. */
export function savedValue(saved: SavedReverse): ReverseValue {
  return {
    ...saved.settings,
    token: "",
    key: "",
    group: saved.settings.group || "tunnel",
    certificate: saved.settings.certificate || "",
    internal: saved.settings.internal || 7001,
    public: saved.unknown?.includes("public") ? 0 : saved.settings.public,
  };
}

/** A new tunnel like a saved one, with a name and a token of its own. */
export function copyOf(saved: SavedReverse, token: string): ReverseValue {
  const value = savedValue(saved);
  return {
    ...value,
    metrics_port: undefined,
    name: "",
    token,
    public: value.public || 443,
    // The certificate of a paired tunnel belongs to that tunnel alone.
    transport:
      value.engine === "rathole" && ["tls", "wss"].includes(value.transport)
        ? "noise"
        : value.transport,
  };
}

export type ReverseChange = {
  /** The message key of the setting. */
  key: string;
  from: string;
  to: string;
  /** Both servers hold this setting. */
  shared: boolean;
};

/** What an edit changes, in the form's order. `word` translates values. */
export function reverseChanges(
  before: ReverseValue,
  after: ReverseValue,
  word: (key: string) => string,
): ReverseChange[] {
  const out: ReverseChange[] = [];
  const add = (key: string, from: unknown, to: unknown, shared: boolean) => {
    if (from !== to)
      out.push({ key, from: String(from || "—"), to: String(to), shared });
  };
  const { engine, role } = after;
  const moved = before.engine !== engine;
  const peer = role === "entrance" ? "destination" : "entrance";
  const toggle = (on: boolean) => word(on ? "on" : "off");
  add("reverseEngine", before.engine, engine, true);
  if (
    moved ||
    normalTransport(engine, before.transport) !==
      normalTransport(engine, after.transport)
  )
    out.push({
      key: "transport",
      from: transportLabel(before.engine, before.transport),
      to: transportLabel(engine, after.transport),
      shared: true,
    });
  if (engine === "frp" && !moved)
    add("mux", toggle(before.mux), toggle(after.mux), true);
  // Backhaul sets the protocol on the entrance alone.
  add(
    "protocol",
    word(before.protocol),
    word(after.protocol),
    engine !== "backhaul",
  );
  add("host", before.host, after.host, true);
  if (holdsPublicPort(engine, role))
    add(
      "publicPort",
      before.public,
      after.public,
      holdsPublicPort(engine, peer),
    );
  add("controlPort", before.control, after.control, true);
  if (after.token) add("token", "••••", word("tokenNew"), true);
  if (after.key) add("noiseKey", "••••", word("tokenNew"), false);
  if (targetOn(engine) === role) {
    // With another engine the service may move to this end; then it is new here.
    const had = targetOn(before.engine) === role;
    add("localIP", had && before.local_ip, after.local_ip, false);
    add("localPort", had && before.local_port, after.local_port, false);
  }
  if (engine === "frp") {
    if (role === "destination")
      add(
        "frpWire",
        before.wire || word("frpDefault"),
        after.wire || word("frpDefault"),
        false,
      );
    add(
      "frpMetrics",
      before.metrics_port || word("off"),
      after.metrics_port || word("off"),
      false,
    );
    if (role === "destination") add("group", before.group, after.group, false);
    if (after.transport === "wss") {
      add("certificate", before.certificate, after.certificate, false);
      if (role === "entrance")
        add("internalPort", before.internal, after.internal, false);
    }
  }
  return out;
}

/** The unit's ID; the engine and the name are part of it. */
export const reverseId = (value: {
  engine: string;
  role: string;
  name: string;
}) => `gtm-${value.engine}-${value.role}-${value.name}`;
