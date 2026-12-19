import type { FlowCounts } from "../operations/types.ts";

export function flowRows(data: FlowCounts) {
  const rows = data.traffic.map((target, i) => ({
    ...target,
    flows: data.destinations[i],
    total:
      target.out == null || target.back == null
        ? undefined
        : target.out + target.back,
  }));
  const bytes = rows.reduce((n, row) => n + (row.total ?? 0), 0);
  return { rows, bytes };
}

export function portLevel(used: number, reference: number) {
  const percent = (100 * used) / reference;
  return {
    percent,
    level: percent >= 90 ? "critical" : percent >= 80 ? "warning" : "normal",
  };
}
