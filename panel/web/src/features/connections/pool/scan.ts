import type { Connection } from "@/lib/api";
export type Scan = {
  status: "ok" | "busy" | "missing" | "unavailable";
  time: string;
  capacity: number;
  used: number;
  tracked?: Record<string, [number, number]>;
  active?: Record<string, number>;
};
export const scanPath = (c: Connection, type: "active" | "memory") =>
  "health/" +
  type +
  "?" +
  new URLSearchParams({ owner: c.id, revision: c.revision });
