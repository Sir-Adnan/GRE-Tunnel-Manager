import {
  Field,
  FieldContent,
  FieldDescription,
  FieldLabel,
} from "@/components/ui/field";
import { Switch } from "@/components/ui/switch";
import { TextField } from "@/components/shared";
import { useT } from "@/lib/i18n";

export type GreOptionValues = {
  returnRoute: boolean;
  fou: boolean;
  port: number;
};

/**
 * The tunnel's optional features: a return route (so a forward on the other
 * server can keep the client IP) and GRE over UDP. Both are off by default;
 * plain GRE stays the normal tunnel.
 */
export function GreOptionsFields({
  value,
  onChange,
  disabled,
}: {
  value: GreOptionValues;
  onChange: (value: GreOptionValues) => void;
  disabled?: boolean;
}) {
  const t = useT();
  return (
    <fieldset className="gre-options">
      <legend>{t("greOptions")}</legend>
      <Field orientation="horizontal">
        <FieldContent>
          <FieldLabel htmlFor="gre-return-route">
            {t("greReturnRoute")}
          </FieldLabel>
          <FieldDescription>{t("greReturnRouteHelp")}</FieldDescription>
        </FieldContent>
        <Switch
          id="gre-return-route"
          checked={value.returnRoute}
          disabled={disabled}
          onCheckedChange={(returnRoute) => onChange({ ...value, returnRoute })}
        />
      </Field>
      <Field orientation="horizontal">
        <FieldContent>
          <FieldLabel htmlFor="gre-fou">{t("greFou")}</FieldLabel>
          <FieldDescription>{t("greFouHelp")}</FieldDescription>
        </FieldContent>
        <Switch
          id="gre-fou"
          checked={value.fou}
          disabled={disabled}
          onCheckedChange={(fou) => onChange({ ...value, fou })}
        />
      </Field>
      {value.fou && (
        <TextField
          id="gre-fou-port"
          label={t("greFouPort")}
          type="number"
          dir="ltr"
          min={1024}
          max={65535}
          value={value.port}
          required
          disabled={disabled}
          onChange={(e) => onChange({ ...value, port: Number(e.target.value) })}
        />
      )}
    </fieldset>
  );
}
