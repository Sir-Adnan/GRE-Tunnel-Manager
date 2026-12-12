import { useState } from "react";
import { api } from "@/lib/api";
import { errorMessage, useT } from "@/lib/i18n";
import { TextField } from "@/components/shared";
import { Button } from "@/components/ui/button";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { FieldGroup } from "@/components/ui/field";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { INVITATION_USES_MAX } from "./hub-model";
import { EnrollSetup } from "./EnrollSetup";
import type { Invitation } from "./types";

/** One shared enrollment code for several exit servers. */
export function HubInviteDialog({ onClose }: { onClose: () => void }) {
  const t = useT();
  const [count, setCount] = useState(3);
  const [prefix, setPrefix] = useState("Exit");
  const [invitation, setInvitation] = useState<Invitation>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const valid =
    count >= 1 && count <= INVITATION_USES_MAX && prefix.trim() !== "";

  async function create() {
    setBusy(true);
    setError("");
    try {
      setInvitation(
        await api<Invitation>("nodes/invitations", {
          name: prefix.trim(),
          uses: count,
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
      <DialogContent
        closeLabel={t("close")}
        scrollLayout="body"
        className="dialog-shell sm:max-w-2xl"
      >
        <DialogHeader>
          <DialogTitle>{t("hubInviteTitle")}</DialogTitle>
          <DialogDescription>{t("hubInviteHelp")}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          {!invitation ? (
            <form
              onSubmit={(event) => {
                event.preventDefault();
                if (valid) void create();
              }}
            >
              <FieldGroup>
                <div className="grid gap-4 sm:grid-cols-2">
                  <TextField
                    id="hub-invite-count"
                    label={t("hubInviteCount")}
                    type="number"
                    min={1}
                    max={INVITATION_USES_MAX}
                    value={count}
                    onChange={(e) => setCount(Number(e.target.value))}
                  />
                  <TextField
                    id="hub-invite-prefix"
                    label={t("hubInvitePrefix")}
                    description={t("hubInvitePrefixHelp")}
                    value={prefix}
                    maxLength={60}
                    onChange={(e) => setPrefix(e.target.value)}
                  />
                </div>
                <Button type="submit" disabled={busy || !valid}>
                  {t("hubInviteCreate")}
                </Button>
              </FieldGroup>
            </form>
          ) : (
            <EnrollSetup
              invitation={invitation}
              servers={count}
              operations="required"
            />
          )}
        </DialogBody>
      </DialogContent>
    </Dialog>
  );
}
