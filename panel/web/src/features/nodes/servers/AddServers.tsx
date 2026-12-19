// Joins one server or several: a name, how many, then the one line to run on
// each of them. Several share a code and take their own hostnames.
import { useState } from "react";
import { TextField } from "@/components/shared";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { FieldGroup } from "@/components/ui/field";
import { api } from "@/lib/api";
import { errorMessage, useT } from "@/lib/i18n";
import { EnrollSetup } from "../EnrollSetup";
import { INVITATION_USES_MAX } from "../hub-model";
import type { Invitation } from "../types";

export function AddServers({ onClose }: { onClose: () => void }) {
  const t = useT();
  const [count, setCount] = useState("1");
  const [name, setName] = useState("");
  const [invitation, setInvitation] = useState<Invitation>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const uses = Number(count);
  const valid =
    Number.isInteger(uses) &&
    uses >= 1 &&
    uses <= INVITATION_USES_MAX &&
    name.trim() !== "";
  async function create() {
    setBusy(true);
    setError("");
    try {
      setInvitation(
        await api<Invitation>("nodes/invitations", {
          name: name.trim(),
          ...(uses > 1 ? { uses } : {}),
        }),
      );
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent closeLabel={t("close")} className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{t("addNode")}</DialogTitle>
          <DialogDescription>
            {t(invitation ? "inviteSecretHelp" : "serverAddHelp")}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          {error && (
            <Alert variant="destructive" role="alert">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          {invitation ? (
            <EnrollSetup invitation={invitation} servers={uses} />
          ) : (
            <form
              onSubmit={(event) => {
                event.preventDefault();
                if (valid) void create();
              }}
            >
              <FieldGroup>
                <p className="text-body leading-relaxed text-muted-foreground">
                  {t("nodeSetupRoles")}
                </p>
                <FieldGroup columns>
                  <TextField
                    id="server-add-name"
                    label={t(uses > 1 ? "hubInvitePrefix" : "name")}
                    description={t(
                      uses > 1 ? "hubInvitePrefixHelp" : "nodeNameHelp",
                    )}
                    value={name}
                    maxLength={60}
                    required
                    onChange={(e) => setName(e.target.value)}
                  />
                  <TextField
                    id="server-add-count"
                    label={t("hubInviteCount")}
                    description={t("serverAddCountHelp")}
                    type="number"
                    inputMode="numeric"
                    dir="ltr"
                    min={1}
                    max={INVITATION_USES_MAX}
                    value={count}
                    required
                    onChange={(e) => setCount(e.target.value)}
                  />
                </FieldGroup>
                <Button type="submit" disabled={busy || !valid}>
                  {t(busy ? "working" : "createInvitation")}
                </Button>
              </FieldGroup>
            </form>
          )}
        </DialogBody>
      </DialogContent>
    </Dialog>
  );
}
