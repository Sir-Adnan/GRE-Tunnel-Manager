import type { Connection, Target } from "@/lib/api";
import { useT } from "@/lib/i18n";
import { movement } from "../pool/plan";
import { poolChange } from "../pool/analysis";
import { durationText } from "../nft-policy";

const labels = {
  name: "name",
  engine: "engine",
  bind: "poolBind",
  ports: "poolPorts",
  protocol: "protocol",
  interface: "poolInterface",
  strategy: "strategy",
  enabled: "status",
  snat: "SNAT",
  snat_pool: "sourcePool",
  sticky_seconds: "nftDuration",
  hash_seed: "paSeed",
  hash_swap: "paSwap",
  sticky_capacity: "poolCapacity",
};
export function PoolDiff({
  before,
  value,
}: {
  before: Connection;
  value: Connection;
}) {
  const t = useT(),
    delta = poolChange(before, value);
  const change =
    value.strategy === "source" && delta.changed
      ? movement(before, value)
      : undefined;
  const describe = (target: Target) =>
    [
      t(target.backup ? "backupTarget" : "primaryTarget"),
      t("weight") + " " + target.weight,
      target.return_at ? new Date(target.return_at * 1000).toISOString() : "",
      target.maintenance
        ? t(target.maintenance === "off" ? "targetStopped" : "targetDraining")
        : "",
    ]
      .filter(Boolean)
      .join(" · ");
  function display(c: Connection, key: keyof typeof labels) {
    if (key === "hash_seed" || key === "hash_swap") return String(c[key] ?? 0);
    if (key === "snat_pool") return c.snat_pool?.join(", ") ?? t("off");
    if (key === "sticky_seconds")
      return c.sticky_seconds ? durationText(c.sticky_seconds, t) : t("off");
    if (key === "sticky_capacity")
      return c.sticky_seconds ? String(c.sticky_capacity ?? 131072) : "—";
    if (key === "enabled")
      return t(c.enabled ? "willStart" : "willSaveDisabled");
    if (key === "strategy") return t(c.strategy);
    return String(c[key] ?? "—");
  }
  return (
    <section className="grid min-w-0 gap-2 rounded-xl border bg-muted/30 p-3 text-xs leading-relaxed wrap-anywhere">
      <h4 className="text-sm font-semibold">{t("poolImpact")}</h4>
      {delta.fields.map((k) => (
        <div key={k}>
          {k === "snat" ? "SNAT" : t(labels[k])} ·{" "}
          <bdi>{display(before, k)}</bdi> {t("poolTo")}{" "}
          <bdi>{display(value, k)}</bdi>
        </div>
      ))}
      {delta.added.map((k) => (
        <div key={k} className="text-(--success-text)">
          {t("poolAdded")} · <bdi dir="ltr">{k}</bdi>
        </div>
      ))}
      {delta.removed.map((k) => (
        <div key={k} className="text-(--destructive-text)">
          {t("poolRemoved")} · <bdi dir="ltr">{k}</bdi>
        </div>
      ))}
      {delta.modified.map((m) => (
        <div key={m.key}>
          <bdi dir="ltr">{m.key}</bdi> · {describe(m.from)} {t("poolTo")}{" "}
          {describe(m.to)}
        </div>
      ))}
      {change && (
        <p>
          {t("paChanged")} ·{" "}
          <bdi dir="ltr">{(change.flows * 100).toFixed(2)}%</bdi> ·{" "}
          {t("paBasis")}
        </p>
      )}
      {delta.reordered && <p>{t("poolReordered")}</p>}
      <p
        className={
          delta.disruptive ? "text-(--warning-text)" : "text-muted-foreground"
        }
      >
        {t(
          !delta.changed
            ? "poolUnchanged"
            : delta.disruptive
              ? "poolDisruptive"
              : "poolNewOnly",
        )}
      </p>
      {delta.memory && (
        <p
          className={
            delta.memory === "poolReset"
              ? "text-(--warning-text)"
              : "text-(--success-text)"
          }
        >
          {t(delta.memory)}
        </p>
      )}
    </section>
  );
}
