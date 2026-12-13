import { CornerUpLeft, Shuffle } from "lucide-react";
import type { ReactNode } from "react";
import { HelpTip } from "@/components/help";
import { TextField } from "@/components/shared";
import { Switch } from "@/components/ui/switch";
import { useT } from "@/lib/i18n";

export type GreOptionValues = {
  returnRoute: boolean;
  fou: boolean;
  port: number;
};

/** One optional feature: what it is, when to use it, its switch and, once on, its own fields. */
function Option({
  id,
  icon,
  title,
  summary,
  help,
  checked,
  disabled,
  onChange,
  children,
}: {
  id: string;
  icon: ReactNode;
  title: string;
  summary: string;
  help: string;
  checked: boolean;
  disabled?: boolean;
  onChange: (checked: boolean) => void;
  children?: ReactNode;
}) {
  return (
    <div className="gre-option" data-on={checked || undefined}>
      <div className="gre-option-head">
        <span className="protect-icon" aria-hidden>
          {icon}
        </span>
        <div className="min-w-0 flex-1">
          <div className="gre-option-title">
            <label htmlFor={id}>{title}</label>
            <HelpTip label={`${title} · ?`}>{help}</HelpTip>
          </div>
          <p>{summary}</p>
        </div>
        <Switch
          id={id}
          checked={checked}
          disabled={disabled}
          onCheckedChange={onChange}
        />
      </div>
      {checked && children && <div className="gre-option-body">{children}</div>}
    </div>
  );
}

/**
 * The tunnel's optional features: a return route (so a forward on the other
 * server can keep the client IP) and GRE over UDP. Both are off by default;
 * plain GRE stays the normal tunnel.
 */
export function GreOptionsFields({
  value,
  error,
  onChange,
  disabled,
}: {
  value: GreOptionValues;
  /** Why GRE over UDP cannot be used as it is set. */
  error?: string;
  onChange: (value: GreOptionValues) => void;
  disabled?: boolean;
}) {
  const t = useT();
  return (
    <div className="gre-options">
      <Option
        id="gre-return-route"
        icon={<CornerUpLeft />}
        title={t("greReturnRoute")}
        summary={t("greReturnRouteShort")}
        help={t("greReturnRouteHelp")}
        checked={value.returnRoute}
        disabled={disabled}
        onChange={(returnRoute) => onChange({ ...value, returnRoute })}
      />
      <Option
        id="gre-fou"
        icon={<Shuffle />}
        title={t("greFou")}
        summary={t("greFouShort")}
        help={t("greFouHelp")}
        checked={value.fou}
        disabled={disabled}
        onChange={(fou) => onChange({ ...value, fou })}
      >
        <TextField
          id="gre-fou-port"
          label={t("greFouPort")}
          type="number"
          inputMode="numeric"
          min={1024}
          max={65535}
          value={value.port}
          required
          disabled={disabled}
          error={error}
          onChange={(event) =>
            onChange({ ...value, port: Number(event.target.value) })
          }
        />
      </Option>
    </div>
  );
}
