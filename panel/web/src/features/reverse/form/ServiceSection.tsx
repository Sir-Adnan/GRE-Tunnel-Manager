// Where the tunnel hands traffic over, on the end whose engine sets it, and
// FRP's own extras: its group and the certificate of a WSS gateway.
import { Target } from "lucide-react";
import { FormSection } from "@/components/FormSection";
import { TextField } from "@/components/shared";
import { FieldGroup } from "@/components/ui/field";
import { useT } from "@/lib/i18n";
import { targetOn } from "../engines";
import type { ReverseValue } from "./draft";
import type { ChangeReverse } from "./use-reverse-draft";

export function ServiceSection({
  value,
  change,
}: {
  value: ReverseValue;
  change: ChangeReverse;
}) {
  const t = useT();
  const showTarget = targetOn(value.engine) === value.role;
  const frp = value.engine === "frp";
  if (!showTarget && !frp) return null;
  return (
    <FormSection
      icon={<Target />}
      title={t("reverseService")}
      description={t(
        !showTarget
          ? "reverseFrpExtras"
          : value.engine === "backhaul"
            ? "backhaulTargetHelp"
            : "reverseServiceDesc",
      )}
    >
      <FieldGroup columns>
        {showTarget && (
          <>
            <TextField
              id="reverse-local-ip"
              label={t("localIP")}
              dir="ltr"
              value={value.local_ip}
              onChange={(event) =>
                change("local_ip", event.target.value.trim())
              }
              required
            />
            <TextField
              id="reverse-local-port"
              label={t("localPort")}
              type="number"
              inputMode="numeric"
              min={1}
              max={65535}
              value={value.local_port || ""}
              onChange={(event) =>
                change("local_port", Number(event.target.value))
              }
              required
            />
          </>
        )}
        {frp && (
          <TextField
            id="reverse-group"
            label={t("group")}
            value={value.group}
            onChange={(event) => change("group", event.target.value)}
            required
            pattern="[a-zA-Z0-9_\-]{1,32}"
          />
        )}
        {frp && value.transport === "wss" && (
          <>
            <TextField
              id="reverse-cert"
              label={t("certificate")}
              dir="ltr"
              value={value.certificate}
              onChange={(event) => change("certificate", event.target.value)}
              required
            />
            <TextField
              id="reverse-internal"
              label={t("internalPort")}
              type="number"
              inputMode="numeric"
              min={1}
              max={65535}
              value={value.internal || ""}
              onChange={(event) =>
                change("internal", Number(event.target.value))
              }
              required
            />
          </>
        )}
      </FieldGroup>
    </FormSection>
  );
}
