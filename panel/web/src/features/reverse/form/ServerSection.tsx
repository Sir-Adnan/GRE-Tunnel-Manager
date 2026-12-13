// "This server" in the reverse form: its role, the entrance's address, the two
// ports and the shared token.
import { DoorOpen, KeyRound, Server } from "lucide-react";
import { AddressPicks } from "@/components/AddressPicks";
import { CopyButton } from "@/components/CopyButton";
import { FormSection } from "@/components/FormSection";
import { OptionCards } from "@/components/OptionCards";
import { TextField } from "@/components/shared";
import { Button } from "@/components/ui/button";
import { FieldGroup } from "@/components/ui/field";
import { PortNote } from "@/features/connections/form/PreflightNotes";
import { usePortCheck } from "@/features/connections/form/use-preflight";
import { useT } from "@/lib/i18n";
import {
  controlProtocol,
  hexToken,
  holdsPublicPort,
  normalTransport,
} from "../engines";
import type { ReverseValue } from "./draft";
import type { ChangeReverse } from "./use-reverse-draft";

const randomToken = () => hexToken(crypto.getRandomValues(new Uint8Array(32)));

const isNoise = (value?: ReverseValue) =>
  value?.engine === "rathole" &&
  normalTransport("rathole", value.transport) === "noise";

export function ServerSection({
  value,
  saved,
  display,
  addresses,
  change,
  onDisplay,
}: {
  value: ReverseValue;
  /** An edit: the settings as saved. */
  saved?: ReverseValue;
  /** An edit changes the display name; the technical one stays. */
  display: string;
  /** This server's addresses, one tap away for an entrance. */
  addresses: string[];
  change: ChangeReverse;
  onDisplay: (name: string) => void;
}) {
  const t = useT();
  const entrance = value.role === "entrance";
  const showPublic = saved
    ? holdsPublicPort(value.engine, value.role)
    : value.engine !== "backhaul" || entrance;
  const control = controlProtocol(value.engine, value.transport);
  // Only the entrance listens; a port the tunnel already has is its own.
  const check = (port: number, protocol: string, kept?: boolean) =>
    entrance && port && !kept
      ? { protocol, bind: "0.0.0.0", ports: String(port) }
      : undefined;
  const publicCheck = usePortCheck(
    check(
      value.public,
      value.protocol,
      saved?.public === value.public && saved.protocol === value.protocol,
    ),
  );
  const controlCheck = usePortCheck(
    check(
      value.control,
      control,
      saved?.control === value.control &&
        controlProtocol(saved.engine, saved.transport) === control,
    ),
  );
  const same = showPublic && value.public === value.control;
  const port = (id: string, key: "public" | "control", label: string) => (
    <TextField
      id={id}
      label={t(label)}
      type="number"
      inputMode="numeric"
      min={1}
      max={65535}
      value={value[key] || ""}
      error={key === "control" && same ? t("reversePortsSame") : undefined}
      onChange={(event) => change(key, Number(event.target.value))}
      required
    />
  );
  return (
    <FormSection
      icon={<Server />}
      title={t("reverseServer")}
      description={t(saved ? "reverseEditServerDesc" : "reverseServerDesc")}
    >
      {!saved && (
        <OptionCards
          name="reverse-role"
          label={t("role")}
          value={value.role}
          columns={2}
          options={[
            {
              id: "entrance",
              icon: <DoorOpen />,
              title: t("entrance"),
              help: t("reverseRoleEntranceHelp"),
            },
            {
              id: "destination",
              icon: <Server />,
              title: t("destinationRole"),
              help: t(
                value.engine === "backhaul"
                  ? "reverseRoleDestinationBackhaul"
                  : "reverseRoleDestinationHelp",
              ),
            },
          ]}
          onChange={(role) => change("role", role)}
        />
      )}
      <FieldGroup columns>
        <div className="checked-field">
          <TextField
            id="reverse-host"
            label={t("host")}
            help={t(entrance ? "reverseHostHere" : "reverseHostThere")}
            value={value.host}
            onChange={(event) => change("host", event.target.value.trim())}
            dir="ltr"
            required
          />
          {entrance && (
            <AddressPicks
              value={value.host}
              addresses={addresses}
              onPick={(ip) => change("host", ip)}
            />
          )}
        </div>
        {saved ? (
          <TextField
            id="reverse-name"
            label={t("renameDisplay")}
            help={t("renameHelp")}
            value={display}
            onChange={(event) => onDisplay(event.target.value)}
            pattern="[a-zA-Z0-9][a-zA-Z0-9_. \-]{0,39}"
            maxLength={40}
          />
        ) : (
          <TextField
            id="reverse-name"
            label={t("name")}
            optional
            help={t("reverseNameHelp")}
            placeholder={`tunnel-${value.public}`}
            value={value.name}
            onChange={(event) => change("name", event.target.value)}
            pattern="[a-zA-Z0-9_\-]{1,32}"
            maxLength={32}
          />
        )}
        {showPublic && (
          <div className="checked-field">
            {port("reverse-public", "public", "publicPort")}
            <PortNote single engine={value.engine} check={publicCheck} />
          </div>
        )}
        <div className="checked-field">
          {port("reverse-control", "control", "controlPort")}
          {!same && (
            <PortNote single engine={value.engine} check={controlCheck} />
          )}
        </div>
      </FieldGroup>
      <div className="token-row">
        <TextField
          id="reverse-token"
          label={t("token")}
          help={t(saved ? "reverseTokenKept" : "reverseTokenHelp")}
          type="password"
          dir="ltr"
          value={value.token}
          placeholder={saved && t("tokenUnchanged")}
          onChange={(event) => change("token", event.target.value.trim())}
          minLength={24}
          maxLength={128}
          pattern="[a-zA-Z0-9_\-]{24,128}"
          required={!saved}
          autoComplete="new-password"
        />
        <div className="token-row-actions">
          <Button
            type="button"
            variant="outline"
            onClick={() => change("token", randomToken())}
          >
            <KeyRound data-icon="inline-start" />
            {t("generate")}
          </Button>
          {value.token && (
            <CopyButton
              variant="ghost"
              text={value.token}
              label={t("reverseCopyToken")}
            />
          )}
        </div>
      </div>
      {isNoise(value) && !entrance && (
        <TextField
          id="noise-public-key"
          label={t("noiseKey")}
          help={t("noiseKeyHelp")}
          dir="ltr"
          value={value.key}
          // The saved key stays unless the entrance got a new one.
          placeholder={isNoise(saved) ? t("tokenUnchanged") : undefined}
          required={!isNoise(saved)}
          onChange={(event) => change("key", event.target.value.trim())}
          pattern="[A-Za-z0-9+\/]{43}="
          maxLength={44}
        />
      )}
    </FormSection>
  );
}
