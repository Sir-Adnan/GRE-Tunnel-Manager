import { ArrowLeftRight, Globe, MapPin, Server } from "lucide-react";
import type { ReactNode } from "react";
import { AddressPicks } from "@/components/AddressPicks";
import { ChoiceCards } from "@/components/ChoiceCards";
import { TextField } from "@/components/shared";
import { useT } from "@/lib/i18n";
import { addressValid } from "./model";

export type GreRole = "iran" | "kharej";

const roleKey: Record<GreRole, string> = {
  iran: "greRoleIran",
  kharej: "greRoleKharej",
};

/** Which side this server is; the other server takes the other one. */
export function GreRoleCards({
  id,
  value,
  onChange,
}: {
  id: string;
  value: GreRole;
  onChange: (role: GreRole) => void;
}) {
  const t = useT();
  return (
    <ChoiceCards
      compact
      name={id}
      label={t("role")}
      value={value}
      choices={[
        {
          id: "iran",
          icon: <MapPin />,
          title: t("greRoleIran"),
          help: t("greRoleIranHelp"),
        },
        {
          id: "kharej",
          icon: <Globe />,
          title: t("greRoleKharej"),
          help: t("greRoleKharejHelp"),
        },
      ]}
      onChange={onChange}
    />
  );
}

/** This server's public IP, with its other addresses one tap away. */
export function LocalAddressField({
  id,
  value,
  addresses,
  disabled,
  onChange,
}: {
  id: string;
  value: string;
  addresses: string[];
  disabled?: boolean;
  onChange: (address: string) => void;
}) {
  const t = useT();
  return (
    <div className="checked-field">
      <TextField
        id={id}
        label={t("greLocalIP")}
        dir="ltr"
        value={value}
        required
        disabled={disabled}
        autoComplete="off"
        spellCheck={false}
        error={value && !addressValid(value) ? t("greAddressInvalid") : ""}
        onChange={(event) => onChange(event.target.value.trim())}
      />
      <AddressPicks
        value={value}
        addresses={addresses}
        disabled={disabled}
        onPick={onChange}
      />
    </div>
  );
}

function End({
  title,
  side,
  children,
}: {
  title: string;
  side: GreRole;
  children: ReactNode;
}) {
  const t = useT();
  return (
    <div className="gre-end">
      <div className="gre-end-head">
        <span className="gre-end-icon" aria-hidden>
          <Server />
        </span>
        <span className="min-w-0">
          <strong>{title}</strong>
          <span>{t(roleKey[side])}</span>
        </span>
      </div>
      {children}
    </div>
  );
}

/**
 * The tunnel as a picture that is also the form: this server, the link with
 * its ID, the other server. Used by the create and edit dialogs.
 */
export function GreLinkFields({
  id,
  tunnel,
  role,
  bind,
  remote,
  addresses,
  disabled,
  onBind,
  onRemote,
}: {
  /** Prefix of the field IDs. */
  id: string;
  /** The tunnel's number. */
  tunnel: number;
  role: GreRole;
  bind: string;
  remote: string;
  addresses: string[];
  disabled?: boolean;
  onBind: (address: string) => void;
  onRemote: (address: string) => void;
}) {
  const t = useT();
  return (
    <div className="gre-link">
      <End title={t("hubThisServer")} side={role}>
        <LocalAddressField
          id={`${id}-bind`}
          value={bind}
          addresses={addresses}
          disabled={disabled}
          onChange={onBind}
        />
      </End>
      <div className="gre-link-wire" aria-hidden>
        <span>
          <ArrowLeftRight />
          <bdi dir="ltr">GRE {tunnel || "—"}</bdi>
        </span>
      </div>
      <End
        title={t("greOtherServer")}
        side={role === "iran" ? "kharej" : "iran"}
      >
        <TextField
          id={`${id}-remote`}
          label={t("peerIP")}
          dir="ltr"
          placeholder="198.51.100.20"
          value={remote}
          required
          disabled={disabled}
          autoComplete="off"
          spellCheck={false}
          error={remote && !addressValid(remote) ? t("greAddressInvalid") : ""}
          onChange={(event) => onRemote(event.target.value.trim())}
        />
      </End>
    </div>
  );
}
