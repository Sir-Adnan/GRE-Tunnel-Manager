// The settings code of a reverse tunnel: what both ends share, as one line to
// copy from one panel and paste into the other. The service address is not in
// it: only the server that reaches the service knows that. It holds the
// shared token, so it is as secret as the token itself. Pure
// functions (relative imports only), so node tests import it directly.
import {
  isReverseEngine,
  noiseKeyFor,
  normalTransport,
  protocolsOf,
  transportsOf,
  type ReverseDraft,
} from "./engines.ts";

const PREFIX = "gtm-reverse-1.";

export type PeerCode = {
  engine: string;
  role: "entrance" | "destination";
  host: string;
  control: number;
  /** Absent when the end that made the code does not know it. */
  public?: number;
  protocol?: string;
  transport: string;
  mux: boolean;
  group: string;
  token: string;
  /** The entrance's Noise public key, for a rathole destination. */
  key?: string;
  name?: string;
};

const encode = (text: string) =>
  btoa(text).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const decode = (text: string) =>
  atob(text.replaceAll("-", "+").replaceAll("_", "/"));

/** The other server's settings for this draft: the same link, the other role. */
export function peerCode(draft: ReverseDraft & { name?: string }): string {
  const role = draft.role === "entrance" ? "destination" : "entrance";
  const code: PeerCode = {
    engine: draft.engine,
    role,
    host: draft.host,
    control: draft.control,
    ...(draft.unknown?.includes("public") ? {} : { public: draft.public }),
    ...(draft.unknown?.includes("protocol")
      ? {}
      : { protocol: draft.protocol }),
    transport: normalTransport(draft.engine, draft.transport),
    mux: draft.mux,
    group: draft.group,
    token: draft.token,
    ...(noiseKeyFor(draft) ? { key: draft.key } : {}),
    ...(draft.name ? { name: draft.name } : {}),
  };
  return PREFIX + encode(JSON.stringify(code));
}

const port = (value: unknown): value is number =>
  Number.isInteger(value) && Number(value) >= 1 && Number(value) <= 65535;
const word = (value: unknown, pattern: RegExp): value is string =>
  typeof value === "string" && pattern.test(value);
const address = /^[0-9a-fA-F.:]{2,45}$/;

/** Reads a pasted code; undefined unless every value is one the form allows. */
export function readPeerCode(text: string): PeerCode | undefined {
  const line = text.trim();
  if (!line.startsWith(PREFIX) || line.length > 4096) return undefined;
  let raw: Record<string, unknown>;
  try {
    raw = JSON.parse(decode(line.slice(PREFIX.length)));
  } catch {
    return undefined;
  }
  if (typeof raw !== "object" || raw === null) return undefined;
  const { engine, role, host, protocol, transport, token, group, key, name } =
    raw;
  if (
    typeof engine !== "string" ||
    !isReverseEngine(engine) ||
    (role !== "entrance" && role !== "destination") ||
    !word(host, address) ||
    !port(raw.control) ||
    (raw.public !== undefined && !port(raw.public)) ||
    typeof transport !== "string" ||
    !transportsOf(engine).some((item) => item.value === transport) ||
    (protocol !== undefined &&
      !protocolsOf(engine, transport).includes(String(protocol))) ||
    (key !== undefined && !word(key, /^[A-Za-z0-9+/]{43}=$/)) ||
    !word(token, /^[a-zA-Z0-9_-]{24,128}$/) ||
    !word(group, /^[a-zA-Z0-9_-]{0,32}$/) ||
    (name !== undefined && !word(name, /^[a-zA-Z0-9_-]{1,32}$/))
  )
    return undefined;
  return {
    engine,
    role,
    host,
    control: raw.control,
    ...(raw.public === undefined ? {} : { public: raw.public as number }),
    ...(protocol === undefined ? {} : { protocol: String(protocol) }),
    transport,
    mux: raw.mux === true,
    group: group || "tunnel",
    token,
    ...(key ? { key: key as string } : {}),
    ...(name ? { name: name as string } : {}),
  };
}
