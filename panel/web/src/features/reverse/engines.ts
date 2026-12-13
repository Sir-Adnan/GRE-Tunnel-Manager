// What the reverse form knows about each engine: its transports, which
// service protocols a transport carries, where the target is set and the
// defaults a new tunnel starts from. Pure data and functions (no React, no
// path aliases), so node tests import it directly. The server validates the
// same rules again (model.ReverseEngines, BackhaulProtocol, GostTransports).

export type ReverseEngine = "backhaul" | "gost" | "rathole" | "frp";

/** UI order: fastest measured first; a new form starts on the first installed one. */
export const REVERSE_ENGINE_ORDER: ReverseEngine[] = [
  "backhaul",
  "gost",
  "rathole",
  "frp",
];

/** Short traits a transport card shows as its title (trait_<id> messages). */
export type Trait =
  | "plain"
  | "noise"
  | "mux"
  | "web"
  | "https"
  | "tls"
  | "api"
  | "udp"
  | "gateway";

export type Transport = {
  value: string;
  label: string;
  traits: Trait[];
  /** Only some builds have it (rathole WebSocket and TLS: the x86_64 build). */
  x86Only?: boolean;
  /**
   * Where it can be set up: "paired" needs both servers in the hub (rathole
   * TLS and WSS carry a certificate the hub makes), "single" needs files on
   * this server (FRP WSS names a local certificate).
   */
  only?: "paired" | "single";
};

export const FRP_TRANSPORTS: Transport[] = [
  { value: "tcp", label: "TCP", traits: ["plain"] },
  { value: "websocket", label: "WebSocket", traits: ["web"] },
  { value: "wss", label: "WSS", traits: ["gateway"], only: "single" },
  { value: "quic", label: "QUIC", traits: ["tls", "udp"] },
  { value: "kcp", label: "KCP", traits: ["udp"] },
];

export const RATHOLE_TRANSPORTS: Transport[] = [
  { value: "noise", label: "Noise NK", traits: ["noise"] },
  { value: "plain", label: "TCP", traits: ["plain"] },
  { value: "websocket", label: "WebSocket", traits: ["web"], x86Only: true },
  {
    value: "tls",
    label: "TLS",
    traits: ["tls"],
    x86Only: true,
    only: "paired",
  },
  {
    value: "wss",
    label: "WSS",
    traits: ["https"],
    x86Only: true,
    only: "paired",
  },
];

// Backhaul 0.7.2 (checked locally): udp carries UDP only, tcp can add UDP
// over the TCP link and every other transport carries TCP.
export const BACKHAUL_TRANSPORTS: Transport[] = [
  { value: "tcp", label: "TCP", traits: ["plain"] },
  { value: "tcpmux", label: "TCP mux", traits: ["plain", "mux"] },
  { value: "ws", label: "WebSocket", traits: ["web"] },
  { value: "wsmux", label: "WS mux", traits: ["web", "mux"] },
  { value: "wss", label: "WSS", traits: ["https"] },
  { value: "wssmux", label: "WSS mux", traits: ["https", "mux"] },
  { value: "udp", label: "UDP", traits: ["udp"] },
];

// GOST 3.3.3 relay transports. Each one carries TCP and UDP services (UDP
// rides the relay), so the protocol does not depend on the transport.
export const GOST_TRANSPORTS: Transport[] = [
  { value: "tcp", label: "TCP", traits: ["plain"] },
  { value: "tls", label: "TLS", traits: ["tls"] },
  { value: "mtls", label: "TLS mux", traits: ["tls", "mux"] },
  { value: "ws", label: "WebSocket", traits: ["web"] },
  { value: "mws", label: "WS mux", traits: ["web", "mux"] },
  { value: "wss", label: "WSS", traits: ["https"] },
  { value: "mwss", label: "WSS mux", traits: ["https", "mux"] },
  { value: "grpc", label: "gRPC", traits: ["api"] },
  { value: "h2", label: "HTTP/2", traits: ["api"] },
  { value: "kcp", label: "KCP", traits: ["udp"] },
  { value: "quic", label: "QUIC", traits: ["tls", "udp"] },
];

const TRANSPORTS: Record<ReverseEngine, Transport[]> = {
  backhaul: BACKHAUL_TRANSPORTS,
  gost: GOST_TRANSPORTS,
  rathole: RATHOLE_TRANSPORTS,
  frp: FRP_TRANSPORTS,
};

export function isReverseEngine(value: string): value is ReverseEngine {
  return (REVERSE_ENGINE_ORDER as string[]).includes(value);
}

/**
 * The transports one setup can make: this server alone (default) or both
 * servers through the hub (paired). An edit also keeps the saved one.
 */
export function transportsOf(
  engine: string,
  paired = false,
  saved = "",
): Transport[] {
  if (!isReverseEngine(engine)) return [];
  const skip = paired ? "single" : "paired";
  return TRANSPORTS[engine].filter(
    (item) => item.only !== skip || item.value === saved,
  );
}

/** rathole presets and older callers say "tcp" (or nothing) for Noise. */
export function normalTransport(engine: string, transport: string): string {
  if (
    engine === "rathole" &&
    !["plain", "websocket", "tls", "wss"].includes(transport)
  )
    return "noise";
  return transport;
}

export function transportLabel(engine: string, transport: string): string {
  const value = normalTransport(engine, transport);
  return (
    (isReverseEngine(engine) ? TRANSPORTS[engine] : []).find(
      (item) => item.value === value,
    )?.label ?? value
  );
}

/** What the control port listens on: QUIC, KCP and UDP transports take a UDP port. */
export function controlProtocol(engine: string, transport: string) {
  const value = normalTransport(engine, transport);
  return (isReverseEngine(engine) ? TRANSPORTS[engine] : [])
    .find((item) => item.value === value)
    ?.traits.includes("udp")
    ? "udp"
    : "tcp";
}

export function backhaulProtocols(transport: string): string[] {
  if (transport === "udp") return ["udp"];
  if (transport === "tcp") return ["tcp", "both"];
  return ["tcp"];
}

export function protocolsOf(engine: string, transport: string): string[] {
  return engine === "backhaul"
    ? backhaulProtocols(transport)
    : ["tcp", "udp", "both"];
}

/** Keeps the protocol when the transport still carries it. */
export function protocolFor(
  engine: string,
  transport: string,
  protocol: string,
): string {
  const allowed = protocolsOf(engine, transport);
  return allowed.includes(protocol) ? protocol : allowed[0];
}

/**
 * Backhaul's entrance holds the target the destination dials; the others set
 * the target on the destination.
 */
export function targetOn(engine: string): "entrance" | "destination" {
  return engine === "backhaul" ? "entrance" : "destination";
}

/**
 * Whether this end's configuration holds the entrance's public port. The
 * destinations of rathole and Backhaul only dial the control port.
 */
export function holdsPublicPort(engine: string, role: string): boolean {
  return role === "entrance" || engine === "frp" || engine === "gost";
}

export function engineDefaults(engine: string) {
  return {
    transport: engine === "rathole" ? "noise" : "tcp",
    mux: engine === "frp",
    protocol: "tcp",
  };
}

/** The first installed engine in UI order, else the first one. */
export function preferredEngine(installed: Set<string>): ReverseEngine {
  return (
    REVERSE_ENGINE_ORDER.find((engine) => installed.has(engine)) ??
    REVERSE_ENGINE_ORDER[0]
  );
}

type PresetLike = {
  id: string;
  engine: string;
  transport?: string;
  protocol?: string;
  mux?: boolean;
};

/**
 * Whether a preset's protocol is part of what it means: only when the engine
 * has several presets on the same transport (rathole's TCP, UDP, TCP + UDP).
 * Elsewhere the protocol is the operator's own choice and a preset keeps it.
 */
export function presetSetsProtocol<P extends PresetLike>(
  presets: P[],
  preset: P,
): boolean {
  const transport = normalTransport(preset.engine, preset.transport ?? "");
  return (
    presets.filter(
      (other) =>
        other.engine === preset.engine &&
        normalTransport(other.engine, other.transport ?? "") === transport,
    ).length > 1
  );
}

/** The preset these settings match, so cards and transports stay in step. */
export function matchingPreset<P extends PresetLike>(
  presets: P[],
  settings: {
    engine: string;
    transport: string;
    protocol: string;
    mux: boolean;
  },
): P | undefined {
  const transport = normalTransport(settings.engine, settings.transport);
  return presets.find(
    (preset) =>
      preset.engine === settings.engine &&
      normalTransport(preset.engine, preset.transport ?? "") === transport &&
      (preset.mux === undefined ||
        settings.engine !== "frp" ||
        preset.mux === settings.mux) &&
      (preset.protocol === undefined ||
        !presetSetsProtocol(presets, preset) ||
        preset.protocol === settings.protocol),
  );
}

export type ReverseDraft = {
  engine: string;
  role: string;
  host: string;
  control: number;
  public: number;
  protocol: string;
  transport: string;
  mux: boolean;
  token: string;
  group: string;
  /** The public key of a Noise entrance, once it has one. */
  key?: string;
  /** Settings this end does not know ("public", "protocol"). */
  unknown?: readonly string[];
};

/**
 * What the other server needs, as [message key, value] rows: the opposite
 * role and every value both ends must share. Values the other side decides
 * for itself (its target) are named, not guessed.
 */
export function peerSettings(draft: ReverseDraft): [string, string][] {
  const role = draft.role === "entrance" ? "destination" : "entrance";
  const rows: [string, string][] = [
    ["method", draft.engine],
    ["role", role],
    ["host", draft.host],
    ["controlPort", String(draft.control)],
  ];
  // Backhaul's destination has no public port; every other end shares it.
  const known = (key: string) => !draft.unknown?.includes(key);
  if ((draft.engine !== "backhaul" || role === "entrance") && known("public"))
    rows.push(["publicPort", String(draft.public)]);
  rows.push(["transport", transportLabel(draft.engine, draft.transport)]);
  if ((draft.engine !== "backhaul" || role === "entrance") && known("protocol"))
    rows.push(["protocol", draft.protocol]);
  if (draft.engine === "frp") {
    rows.push(["mux", draft.mux ? "on" : "off"]);
    if (role === "destination") rows.push(["group", draft.group]);
  }
  rows.push(["token", draft.token]);
  if (noiseKeyFor(draft)) rows.push(["noiseKey", draft.key!]);
  return rows;
}

/** A Noise destination needs the entrance's public key; nothing else does. */
export function noiseKeyFor(draft: ReverseDraft): boolean {
  return Boolean(
    draft.key &&
    draft.engine === "rathole" &&
    draft.role === "entrance" &&
    normalTransport("rathole", draft.transport) === "noise",
  );
}

/** Does the other server set the service target itself? */
export function peerSetsTarget(engine: string, role: string): boolean {
  const peer = role === "entrance" ? "destination" : "entrance";
  return targetOn(engine) === peer;
}

/** A token as hex: 32 random bytes give 64 characters. */
export function hexToken(bytes: Uint8Array): string {
  return Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join(
    "",
  );
}
