import { useId } from "react";
import {
  ArrowRight,
  CircleCheck,
  TriangleAlert,
  WandSparkles,
} from "lucide-react";
import { Input } from "@/components/ui/input";
import { HelpTip } from "@/components/help";
import { useT } from "@/lib/i18n";
import type { BackupLocal, BackupReview } from "./contract";

type Values = Record<string, string>;

/** One value of the backup, whether this server has it, and its replacement. */
function MappingRow({
  item,
  kind,
  value,
  disabled,
  onChange,
}: {
  item: BackupLocal;
  kind: string;
  value: string;
  disabled: boolean;
  onChange: (next: string) => void;
}) {
  const t = useT();
  const id = useId();
  const next = value.trim();
  const state = next
    ? next === item.suggest
      ? "suggested"
      : "changed"
    : item.here
      ? "ok"
      : "missing";
  const Icon =
    state === "missing"
      ? TriangleAlert
      : state === "suggested"
        ? WandSparkles
        : CircleCheck;
  return (
    <li className="restore-map" data-state={state}>
      <label htmlFor={id} className="restore-map-from">
        <span className="text-caption text-muted-foreground">{kind}</span>
        <code className="ltr-value break-all">{item.value}</code>
      </label>
      <ArrowRight className="restore-map-arrow" aria-hidden />
      <div className="flex min-w-0 flex-col gap-1">
        <Input
          id={id}
          dir="ltr"
          value={value}
          disabled={disabled}
          placeholder={t("backupKeepValue")}
          aria-describedby={`${id}-state`}
          onChange={(event) => onChange(event.target.value)}
        />
        <span id={`${id}-state`} className="restore-map-state">
          <Icon aria-hidden />
          {t(`restoreMap_${state}`)}
        </span>
      </div>
    </li>
  );
}

/**
 * Address and interface replacements. What the old server bound itself to
 * comes first with a proposal; peers and destinations rarely change, so they
 * wait behind a disclosure.
 */
export function MigrationFields({
  review,
  addresses,
  interfaces,
  disabled,
  onAddressChange,
  onInterfaceChange,
}: {
  review: BackupReview;
  addresses: Values;
  interfaces: Values;
  disabled: boolean;
  onAddressChange: (from: string, to: string) => void;
  onInterfaceChange: (from: string, to: string) => void;
}) {
  const t = useT();
  const own = new Set(review.local.map((item) => item.value));
  const others = review.addresses.filter(
    (ip) => ip !== "0.0.0.0" && ip !== "::" && !own.has(ip),
  );
  const local = review.local.length + review.local_interfaces.length;
  if (!local && !others.length) return null;
  return (
    <section className="flex flex-col gap-3" aria-label={t("backupMigration")}>
      <div className="flex items-center gap-2">
        <h3 className="text-body font-medium">{t("backupMigration")}</h3>
        <HelpTip label={t("backupMigration")}>{t("backupMappingHelp")}</HelpTip>
      </div>
      {local > 0 && (
        <ul className="restore-maps">
          {review.local.map((item) => (
            <MappingRow
              key={item.value}
              item={item}
              kind={`${t("restoreOldAddress")} · ${item.value.includes(":") ? "IPv6" : "IPv4"}`}
              value={addresses[item.value] ?? ""}
              disabled={disabled}
              onChange={(next) => onAddressChange(item.value, next)}
            />
          ))}
          {review.local_interfaces.map((item) => (
            <MappingRow
              key={item.value}
              item={item}
              kind={t("interface")}
              value={interfaces[item.value] ?? ""}
              disabled={disabled}
              onChange={(next) => onInterfaceChange(item.value, next)}
            />
          ))}
        </ul>
      )}
      {others.length > 0 && (
        <details className="restore-more">
          <summary>
            {t("restoreOtherAddresses")} <bdi>({others.length})</bdi>
          </summary>
          <p className="text-caption text-muted-foreground">
            {t("restoreOtherHelp")}
          </p>
          <ul className="restore-others">
            {others.map((ip) => (
              <li key={ip}>
                <code className="ltr-value break-all">{ip}</code>
                <Input
                  dir="ltr"
                  aria-label={`${t("backupMigration")} · ${ip}`}
                  placeholder={t("backupKeepValue")}
                  value={addresses[ip] ?? ""}
                  disabled={disabled}
                  onChange={(event) => onAddressChange(ip, event.target.value)}
                />
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
