import { useContext, useState } from "react";
import { agentCommand, enrollCommand } from "@/lib/commands";
import { LocaleContext, useT } from "@/lib/i18n";
import { CommandBlock } from "@/components/CommandBlock";
import { CopyButton } from "@/components/CopyButton";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Checkbox } from "@/components/ui/checkbox";
import type { Invitation } from "./types";

type Extra = "--operations" | "--traffic";

/**
 * What to run on the other server once a code exists: one line that installs
 * the Agent and enrolls it, with the opt-ins chosen here. The plain command
 * and the bare code stay available for an older installer or a paste that
 * cannot carry the whole line.
 */
export function EnrollSetup({
  invitation,
  servers = 1,
  operations = "optional",
}: {
  invitation: Invitation;
  /** How many servers the code admits. */
  servers?: number;
  /** "required": the hub needs it to connect its exits. */
  operations?: "required" | "optional";
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const [operate, setOperate] = useState(true);
  const [traffic, setTraffic] = useState(false);
  const extras: Extra[] = [];
  if (operations === "required" || operate) extras.push("--operations");
  if (traffic) extras.push("--traffic");
  const line = enrollCommand(invitation.code, extras);
  const until = new Date(invitation.expires).toLocaleTimeString(
    locale === "fa" ? "fa-IR-u-nu-latn" : "en-US",
    { hour: "2-digit", minute: "2-digit" },
  );
  const uses = invitation.uses ?? servers;
  return (
    <div className="enroll-setup">
      {location.protocol === "http:" && (
        <Alert>
          <AlertDescription>{t("invitationHttpHelp")}</AlertDescription>
        </Alert>
      )}
      <p className="text-sm font-medium">
        {(uses > 1 ? t("enrollValidMany") : t("enrollValidOnce"))
          .replace("{n}", String(uses))
          .replace("{time}", until)}
      </p>
      <fieldset className="enroll-options">
        <legend className="sr-only">{t("enrollOptions")}</legend>
        <label className="enroll-option">
          <Checkbox
            checked={operations === "required" || operate}
            disabled={operations === "required"}
            onCheckedChange={(on) => setOperate(on === true)}
          />
          <span>
            <span className="font-medium">{t("enrollOperations")}</span>
            <span className="enroll-option-help">
              {t(
                operations === "required"
                  ? "enrollOperationsHub"
                  : "enrollOperationsHelp",
              )}
            </span>
          </span>
        </label>
        <label className="enroll-option">
          <Checkbox
            checked={traffic}
            onCheckedChange={(on) => setTraffic(on === true)}
          />
          <span>
            <span className="font-medium">{t("enrollTraffic")}</span>
            <span className="enroll-option-help">{t("enrollTrafficHelp")}</span>
          </span>
        </label>
      </fieldset>
      {line && <CommandBlock text={line} />}
      <p className="text-xs leading-6 text-muted-foreground">
        {t(uses > 1 ? "enrollCommandHelpMany" : "enrollCommandHelp")}
      </p>
      <details className="enroll-manual">
        <summary>{t("enrollManual")}</summary>
        <div className="flex min-w-0 flex-col gap-3 pt-3">
          <p className="text-xs leading-6 text-muted-foreground">
            {t("manualCopyHelp")}
          </p>
          <CommandBlock text={agentCommand(extras)} />
          <label className="text-sm font-medium" htmlFor="enroll-code">
            {t("enrollmentCode")}
          </label>
          <textarea
            id="enroll-code"
            readOnly
            value={invitation.code}
            dir="ltr"
            rows={4}
            className="w-full min-w-0 rounded-md border bg-background p-3 font-mono text-xs"
            onFocus={(e) => e.target.select()}
          />
          <CopyButton
            variant="outline"
            text={invitation.code}
            label={t("copy")}
          />
        </div>
      </details>
      <p className="text-xs leading-6 text-muted-foreground">
        {t("agentPackageNotice")}
      </p>
    </div>
  );
}
