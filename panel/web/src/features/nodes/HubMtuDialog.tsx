import { useState } from "react";
import { api } from "@/lib/api";
import { errorMessage, useT } from "@/lib/i18n";
import { Button } from "@/components/ui/button";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { FieldGroup } from "@/components/ui/field";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { MTU_VERSION, tunnelId, type HubExit } from "./hub-model";
import { DEFAULT_MTU } from "@/features/gre/mtu";
import { MtuPicker } from "@/features/gre/MtuPicker";

function requestID() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
}

/** Sets one MTU on both ends of the tunnel to an exit. */
export function HubMtuDialog({
  exit,
  suggested,
  onStarted,
  onClose,
}: {
  exit: HubExit;
  /** A measured path MTU, when the health MTU test found one. */
  suggested?: number;
  onStarted: () => void;
  onClose: () => void;
}) {
  const t = useT();
  const [id] = useState(requestID);
  const here = exit.local?.mtu ?? 0;
  const there = exit.far?.mtu ?? 0;
  const [mtu, setMtu] = useState(suggested ?? (here || DEFAULT_MTU));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const limit = exit.address.includes(":") ? 1452 : 1472;
  const problem = !exit.mtuReady
    ? t("hubMtuOutdated").replace("{version}", MTU_VERSION)
    : !here || !there
      ? t("hubOneSideHelp")
      : mtu < 1280 || mtu > limit
        ? t("greMtuRange").replace("{max}", String(limit))
        : "";
  // An unchanged value only disables saving; it is not an error to show.
  const unchanged = mtu === here && mtu === there;

  async function apply() {
    setBusy(true);
    setError("");
    try {
      await api("nodes/mtu", {
        id,
        entrance: { id: "local", revision: "", address: "" },
        exit: {
          id: exit.node.id,
          revision: exit.node.revision,
          address: exit.address,
        },
        gre_id: tunnelId(exit.local!),
        mtu,
        entrance_old: here,
        exit_old: there,
      });
      onStarted();
    } catch (e) {
      setError(errorMessage(e));
      setBusy(false);
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent closeLabel={t("close")} className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>
            {t("hubMtuTitle").replace("{name}", exit.node.name)}
          </DialogTitle>
          <DialogDescription>{t("hubMtuHelp")}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          <FieldGroup>
            {(error || problem) && (
              <Alert variant={error ? "destructive" : "default"}>
                <AlertDescription>{error || problem}</AlertDescription>
              </Alert>
            )}
            <p className="text-sm text-muted-foreground tabular-nums">
              {t("hubMtuNow")
                .replace("{a}", String(here || "—"))
                .replace("{b}", String(there || "—"))}
            </p>
            <MtuPicker
              id="hub-mtu-value"
              value={mtu}
              max={limit}
              current={here && here === there ? here : undefined}
              measured={suggested}
              disabled={busy}
              onChange={setMtu}
            />
          </FieldGroup>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={onClose}>
            {t("cancel")}
          </Button>
          <Button
            disabled={busy || !!problem || unchanged}
            onClick={() => void apply()}
          >
            {t("save")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
