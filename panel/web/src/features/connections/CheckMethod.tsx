import { Activity } from "lucide-react";
import { Choice, TextField } from "@/components/shared";
import type { Connection } from "@/lib/api";
import { useT } from "@/lib/i18n";
import type { HealthMethod } from "../operations/types";
import type { Protection } from "./protection";

const methods = {
  auto: ["probeAuto", "probeAutoHint"],
  tcp: ["healthKindTcp", "probeTCPHint"],
  icmp: ["healthKindIcmp", "probeICMPHint"],
  tls: ["probeTLS", "probeTLSHint"],
  http: ["probeHTTP", "probeHTTPHint"],
  https: ["probeHTTPS", "probeHTTPSHint"],
  passive: ["probePassive", "probePassiveHint"],
  hybrid: ["probeHybrid", "probeHybridHint"],
} as const;

export function CheckMethod({
  connection,
  value,
  onChange,
}: {
  connection: Connection;
  value: Protection;
  onChange: (next: Protection) => void;
}) {
  const t = useT();
  const check = value.check ?? { method: "auto" };
  const method = check.method;
  const active = ["tcp", "http", "https", "tls"].includes(method);
  const automatic =
    connection.engine === "haproxy"
      ? "HAProxy"
      : connection.protocol === "udp"
        ? "ICMP"
        : "TCP";
  const choices = (Object.keys(methods) as HealthMethod[])
    .filter(
      (k) =>
        connection.engine === "nftables" || !["hybrid", "passive"].includes(k),
    )
    .map((k) => ({
      value: k,
      label:
        k === "auto" ? t("probeAuto") + " · " + automatic : t(methods[k][0]),
    }));
  return (
    <div className="my-2 flex min-w-0 items-start gap-3 rounded-xl border bg-muted/20 p-3">
      <span className="protect-icon hidden sm:flex" aria-hidden>
        <Activity />
      </span>
      <div className="grid min-w-0 flex-1 gap-3">
        <Choice
          id="probe-method"
          value={method}
          label={t("probeMethod")}
          choices={choices}
          onChange={(m) =>
            onChange({
              ...value,
              failover: m === "passive" ? false : value.failover,
              check: { method: m as HealthMethod },
            })
          }
        />
        {active && (
          <div className="grid gap-3 sm:grid-cols-2">
            <TextField
              id="probe-port"
              type="number"
              inputMode="numeric"
              dir="ltr"
              min={1}
              max={65535}
              step={1}
              label={t("probePort")}
              placeholder={t("probePortDefault")}
              value={check.port ?? ""}
              onChange={(e) =>
                onChange({
                  ...value,
                  check: {
                    ...check,
                    port: e.target.value ? Number(e.target.value) : undefined,
                  },
                })
              }
            />
            {method !== "tcp" && (
              <TextField
                id="probe-host"
                optional
                label={t("probeHost")}
                dir="ltr"
                placeholder="example.com"
                autoCapitalize="none"
                spellCheck={false}
                maxLength={253}
                pattern="(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?"
                value={check.name ?? ""}
                onChange={(e) =>
                  onChange({
                    ...value,
                    check: { ...check, name: e.target.value || undefined },
                  })
                }
              />
            )}
          </div>
        )}
        <p
          className="text-caption leading-relaxed text-muted-foreground"
          role="status"
        >
          {t(methods[method][1]).replace("{method}", automatic)}
        </p>
        {method !== "auto" && (
          <p className="text-caption text-muted-foreground">
            {t("probeManual")}
          </p>
        )}
        {(method === "icmp" || check.port !== undefined) && value.failover && (
          <p className="text-caption text-warning-text">{t("probeShared")}</p>
        )}
      </div>
    </div>
  );
}
