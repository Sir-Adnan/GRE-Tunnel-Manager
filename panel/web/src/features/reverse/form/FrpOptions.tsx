import { Choice, TextField } from "@/components/shared";
import { useT } from "@/lib/i18n";
import type { ReverseValue } from "./draft";
import type { ChangeReverse } from "./use-reverse-draft";

export function FrpOptions({
  value,
  change,
  verified,
}: {
  value: ReverseValue;
  change: ChangeReverse;
  verified: boolean;
}) {
  const t = useT();
  const port = value.metrics_port;
  const conflict =
    !!port &&
    [value.local_port, value.control, value.public, value.internal].includes(
      port,
    );
  return (
    <details className="rounded-xl border p-3">
      <summary className="cursor-pointer text-sm font-semibold">
        {t("frpAdvanced")}
      </summary>
      <div className="mt-3 grid gap-3">
        {!verified && (
          <p className="text-xs leading-6 text-muted-foreground">
            {t("frpRequired")}
          </p>
        )}
        {value.role === "destination" && (
          <Choice
            id="frp-wire"
            label={t("frpWire")}
            description={t("frpWireHelp")}
            value={value.wire || "auto"}
            choices={[
              { value: "auto", label: t("frpDefault") },
              { value: "v1", label: "V1", disabled: !verified },
              { value: "v2", label: "V2", disabled: !verified },
            ]}
            onChange={(wire) => change("wire", wire === "auto" ? "" : wire)}
          />
        )}
        <TextField
          id="frp-metrics"
          type="number"
          min={1024}
          max={65535}
          inputMode="numeric"
          label={t("frpMetrics")}
          value={port || ""}
          disabled={!verified && !port}
          dir="ltr"
          placeholder={t("frpOff")}
          error={conflict ? t("frpConflict") : undefined}
          onChange={(e) => change("metrics_port", Number(e.target.value))}
        />
        <p className="text-xs leading-6 text-muted-foreground">
          {t("frpMetricsHelp")}
        </p>
      </div>
    </details>
  );
}
