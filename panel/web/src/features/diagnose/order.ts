// Framework-free diagnosis helpers; unit-tested in tests/features.test.mjs.
export type DiagnoseCheck = {
  key: string;
  status: "ok" | "warn" | "fail" | "info";
  detail?: string;
  rtt_ms?: number;
};

export type DiagnoseReport = {
  owner: string;
  time: string;
  status: "ok" | "warn" | "fail";
  checks: DiagnoseCheck[];
  outage?: { start: string; end?: string; reason?: string; endpoint: string };
};

/** The figures of a loss check: an address, lost and sent packets of now, and the last hour in percent. */
export type LossFigures = {
  address?: string;
  lost?: string;
  sent?: string;
  hour?: string;
};

/** Reads "192.0.2.1 · 2/10 · 1h 9.8%"; undefined for a check that counts no packets. */
export function lossFigures(check: DiagnoseCheck): LossFigures | undefined {
  if (!["loss", "gateway"].includes(check.key) || !check.detail) return;
  const out: LossFigures = {};
  for (const part of check.detail.split(" · ")) {
    const now = /^(\d+)\/(\d+)$/.exec(part);
    const hour = /^1h ([\d.]+)%$/.exec(part);
    if (now) [, out.lost, out.sent] = now;
    else if (hour) out.hour = hour[1];
    else out.address = part;
  }
  return out;
}

/** Problems first, then the rest in the order the checks ran. */
export function orderChecks(checks: DiagnoseCheck[]): DiagnoseCheck[] {
  const rank = { fail: 0, warn: 1, info: 2, ok: 3 } as const;
  return checks
    .map((c, i) => ({ c, i }))
    .sort((a, b) => rank[a.c.status] - rank[b.c.status] || a.i - b.i)
    .map(({ c }) => c);
}
