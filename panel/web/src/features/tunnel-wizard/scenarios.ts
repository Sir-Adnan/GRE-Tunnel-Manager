// The "New tunnel" guide: a situation the operator recognizes, and the
// methods that fit it, best measured first (see docs/PERFORMANCE.md). Pure
// data, so node tests can check every preset it names exists.

export type ScenarioId =
  | "standard"
  | "gre_blocked"
  | "upload_cut"
  | "filtered"
  | "many"
  | "udp"
  | "client_ip";

export type Pick =
  | { kind: "gre" }
  | { kind: "reverse"; engine: string; preset: string; protocol?: string };

const gre: Pick = { kind: "gre" };
const reverse = (preset: string, protocol?: string): Pick => ({
  kind: "reverse",
  engine: preset.slice(0, preset.indexOf("-")),
  preset,
  ...(protocol ? { protocol } : {}),
});

export const SCENARIOS: { id: ScenarioId; picks: Pick[] }[] = [
  // GRE in the kernel: the fastest path when the provider lets it through.
  {
    id: "standard",
    picks: [gre, reverse("backhaul-tcp"), reverse("gost-tcp")],
  },
  // Reverse tunnels ride TCP (or WSS) instead of GRE packets.
  {
    id: "gre_blocked",
    picks: [
      reverse("backhaul-tcp"),
      reverse("gost-tcp"),
      reverse("rathole-tcp"),
      reverse("frp-tcp"),
    ],
  },
  // The foreign server dials Iran, so the upload direction is never opened
  // from Iran; measured unaffected where direct relays stalled.
  {
    id: "upload_cut",
    picks: [
      reverse("backhaul-tcp"),
      reverse("backhaul-tcpmux"),
      reverse("gost-tcp"),
      reverse("rathole-tcp"),
    ],
  },
  // Looks like HTTPS or API traffic; GOST WSS mux measured fastest of these.
  {
    id: "filtered",
    picks: [
      reverse("gost-mwss"),
      reverse("backhaul-wssmux"),
      reverse("gost-grpc"),
    ],
  },
  // Shared streams answer a new connection in one round trip.
  {
    id: "many",
    picks: [
      reverse("backhaul-tcpmux"),
      reverse("gost-mwss"),
      reverse("frp-tcp"),
    ],
  },
  // GRE carries UDP natively; the reverse engines carry it over TCP.
  {
    id: "udp",
    picks: [
      gre,
      reverse("backhaul-tcp", "both"),
      reverse("gost-tcp", "both"),
      reverse("rathole-both"),
    ],
  },
  // Only a kernel forward over GRE can hand the real client address on;
  // userspace reverse engines always connect from their own address.
  { id: "client_ip", picks: [gre] },
];

export function scenario(id: string) {
  return SCENARIOS.find((item) => item.id === id);
}

export function pickId(pick: Pick): string {
  return pick.kind === "gre"
    ? "gre"
    : pick.protocol
      ? `${pick.preset}:${pick.protocol}`
      : pick.preset;
}

/** The reverse form's start, carried in the address as engine:preset:protocol. */
export function startParam(pick: Pick): string {
  return pick.kind === "gre"
    ? ""
    : [pick.engine, pick.preset, pick.protocol ?? ""].join(":");
}

/** The same pick for the two-server setup: GRE is "gre". */
export function pairParam(pick: Pick): string {
  return pick.kind === "gre" ? "gre" : startParam(pick);
}

export function parseStart(value: string | null) {
  if (!value) return undefined;
  const [
    engine = "",
    preset = "",
    protocol = "",
    transport = "",
    destination = "",
    port = "",
  ] = value.split(":");
  if (!/^[a-z]+$/.test(engine)) return undefined;
  return {
    engine,
    preset: /^[a-z0-9-]+$/.test(preset) ? preset : undefined,
    protocol: ["tcp", "udp", "both"].includes(protocol) ? protocol : undefined,
    // Only the Tunnel Lab names the rest; presets carry their own transport.
    ...(/^[a-z0-9]+$/.test(transport) ? { transport } : {}),
    ...(/^[0-9a-f]{32}$/.test(destination) ? { destination } : {}),
    ...(/^[1-9][0-9]{0,4}$/.test(port) ? { controlPort: Number(port) } : {}),
  };
}
