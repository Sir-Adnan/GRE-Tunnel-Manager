import { useMemo } from "react";
import { ChartNoAxesCombined } from "lucide-react";
import { useT } from "@/lib/i18n";
import type { Connection } from "@/lib/api";
import { targetPorts } from "@/lib/ports";
import { preferredTargets } from "../nft-policy";
import { addressKey, buckets, distribution, isStable } from "./affinity";

const percent = (n: number) => ((100 * n) / buckets).toFixed(2) + "%";

export function AffinityPreview({
  value,
  before,
}: {
  value: Connection;
  before?: Connection;
}) {
  const t = useT();
  const result = useMemo(() => distribution(value, before), [value, before]);
  if (!result) {
    if (!isStable(value.strategy)) return null;
    return <p className="field-hint">{t("affinityUnavailable")}</p>;
  }
  const { changed, changedIPs, shares } = result;
  const pool = preferredTargets(value.targets);
  return (
    <section className="affinity-preview" aria-label={t("affinityTitle")}>
      <div
        className="flex flex-wrap items-center gap-2 text-sm font-semibold"
        role="status"
      >
        <ChartNoAxesCombined className="size-4" aria-hidden />
        {t(changed === undefined ? "affinityTitle" : "affinityChange")}
        {changed !== undefined && (
          <span className="ms-auto">
            <bdi dir="ltr" className="font-mono text-base">
              {percent(changed)}
            </bdi>
          </span>
        )}
      </div>
      {changed !== undefined && (
        <div className="affinity-track" aria-hidden>
          <span style={{ width: percent(changed) }} />
        </div>
      )}
      {changedIPs !== undefined && changedIPs !== changed && (
        <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
          {t("affinityIPChange")}
          <bdi dir="ltr" className="font-mono font-semibold">
            {percent(changedIPs)}
          </bdi>
        </div>
      )}
      <p className="text-xs leading-relaxed text-muted-foreground">
        {t("affinityScope")}
      </p>
      {new Set(value.targets.map((target) => addressKey(target.ip))).size <
        value.targets.length && (
        <p className="text-xs leading-relaxed text-muted-foreground">
          {t("affinityPorts")}
        </p>
      )}
      {before && before.strategy !== value.strategy && (
        <p className="text-xs leading-relaxed font-medium">
          {t("affinitySwitch")}
        </p>
      )}
      {shares.includes(0) && <p className="field-error">{t("affinityZero")}</p>}
      <details>
        <summary className="cursor-pointer py-2 text-sm font-medium">
          {t("affinityShares")}
        </summary>
        <ol className="grid gap-2">
          {pool.map((target, i) => (
            <li
              key={i}
              className="grid min-w-0 grid-cols-[1fr_auto] items-center gap-x-2 gap-y-1 text-xs"
            >
              <span className="min-w-0 [overflow-wrap:anywhere]">
                <bdi dir="ltr" className="font-mono">
                  {value.targets.indexOf(target) + 1} ·{" "}
                  {target.ip.includes(":") ? "[" + target.ip + "]" : target.ip}:
                  {value.port_mode === "same"
                    ? value.ports
                    : value.port_mode === "map"
                      ? value.remote_ports
                      : targetPorts(target)}
                </bdi>
              </span>
              <bdi dir="ltr" className="font-mono">
                {percent(shares[i])}
              </bdi>
              <div className="affinity-track col-span-2" aria-hidden>
                <span style={{ width: percent(shares[i]) }} />
              </div>
            </li>
          ))}
        </ol>
      </details>
    </section>
  );
}
