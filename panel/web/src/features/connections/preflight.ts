// What the form asks the server before a save: are the ports free, and do
// the destinations answer. Framework-free; unit-tested in
// tests/preflight.test.mjs.
import type { Connection } from "../../lib/api.ts";
import { isHostname, parseSpans, remoteSpans } from "../../lib/ports.ts";

export type PortConflict = {
  port: number;
  protocol: string;
  /** The managed connection that has the port. */
  owner?: string;
  name?: string;
  /** The program that listens on it. */
  process?: string;
};
export type TargetResult = {
  address: string;
  port: number;
  kind: "tcp" | "ping";
  ok: boolean;
  rtt_ms?: number;
  error?: string;
};
export type TestTarget = { address: string; port: number };
export type ConnectionTest = {
  id?: string;
  engine?: string;
  protocol: string;
  bind?: string;
  ports?: string;
  targets?: TestTarget[];
};
export type ConnectionTestReport = {
  conflicts: PortConflict[];
  targets: TargetResult[];
};

const maxTargets = 16;
const kernelEngines = ["nftables", "iptables"];
const address = /^(\d{1,3}(\.\d{1,3}){3}|[0-9a-f:.]*:[0-9a-f:.]*)$/i;

export const targetKey = (t: TestTarget) => `${t.address}|${t.port}`;

/** The port half of the test, or undefined while the ports are not a valid list. */
export function portTest(
  value: Pick<Connection, "id" | "engine" | "protocol" | "bind" | "ports">,
): ConnectionTest | undefined {
  const parsed = parseSpans(value.ports, kernelEngines.includes(value.engine));
  if (!value.ports.trim() || parsed.error || !parsed.spans.length)
    return undefined;
  return {
    ...(value.id && { id: value.id }),
    engine: value.engine,
    protocol: value.protocol,
    bind: value.bind,
    ports: value.ports,
  };
}

/** The address and port each destination is tried on; a mapped range tries its first port. */
export function testTargets(
  value: Pick<
    Connection,
    "engine" | "ports" | "port_mode" | "remote_ports" | "targets"
  >,
  resolved: Record<string, string[] | null | undefined>,
): TestTarget[] {
  const spans = parseSpans(
    value.ports,
    kernelEngines.includes(value.engine),
  ).spans;
  const mapped = remoteSpans(
    spans,
    value.port_mode || "",
    value.remote_ports || "",
    value.targets[0]?.port || 0,
  ).spans[0]?.first;
  const out = new Map<string, TestTarget>();
  for (const target of value.targets) {
    const port = value.port_mode ? mapped : target.port;
    if (!port || port > 65535) continue;
    const hosts = isHostname(target.ip)
      ? (resolved[target.ip] ?? [])
      : [target.ip];
    for (const host of hosts) {
      if (!address.test(host)) continue;
      const one = { address: host, port };
      out.set(targetKey(one), one);
    }
  }
  return [...out.values()].slice(0, maxTargets);
}

/** Taking SSH's port in the kernel hides the SSH service: the one conflict that can lock a person out. */
export function locksOut(engine: string, conflict: PortConflict) {
  return (
    kernelEngines.includes(engine) &&
    conflict.protocol === "tcp" &&
    (conflict.port === 22 || /^sshd/.test(conflict.process ?? ""))
  );
}
