// The questions a tunnel asks before something happens to it: turning it off,
// deleting it, and how Health treats it.
import { useState } from "react";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { ProtectionFields } from "@/features/connections/ProtectionFields";
import { protectionOf } from "@/features/connections/protection";
import { GreDependents } from "@/features/gre/GreDependents";
import { dependents } from "@/features/gre/model";
import type { HealthSettings } from "@/features/operations/types";
import type { Connection, Resource } from "@/lib/api";
import { useT } from "@/lib/i18n";
import { isGRE } from "./model";

type Props = {
  resource: Resource;
  run: (request: unknown) => Promise<void>;
  onClose: () => void;
};

/** Runs one operation and closes; a failure is shown by the page's own dialog. */
function useAsk({ run, onClose }: Pick<Props, "run" | "onClose">) {
  const [busy, setBusy] = useState(false);
  async function submit(request: unknown) {
    setBusy(true);
    try {
      await run(request);
      onClose();
    } catch {
      /* global operation feedback */
    } finally {
      setBusy(false);
    }
  }
  return { busy, submit };
}

export function TurnOffTunnel({
  resource,
  connections,
  ...rest
}: Props & { connections: Connection[] }) {
  const t = useT();
  const { busy, submit } = useAsk(rest);
  return (
    <Dialog open onOpenChange={(open) => !open && !busy && rest.onClose()}>
      <DialogContent closeLabel={t("close")}>
        <DialogHeader>
          <DialogTitle>
            {t("greTurnOffTitle").replace("{name}", resource.name)}
          </DialogTitle>
          <DialogDescription>{t("greTurnOffHelp")}</DialogDescription>
        </DialogHeader>
        <GreDependents list={dependents(resource, connections)} />
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={rest.onClose}>
            {t("cancel")}
          </Button>
          <Button
            variant="destructive"
            disabled={busy}
            onClick={() =>
              void submit({
                action: "service",
                service: resource.id,
                verb: "disable",
              })
            }
          >
            {t(busy ? "working" : "greTurnOff")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function DeleteTunnel({
  resource,
  connections,
  ...rest
}: Props & { connections: Connection[] }) {
  const t = useT();
  const { busy, submit } = useAsk(rest);
  const riders = dependents(resource, connections);
  return (
    <Dialog open onOpenChange={(open) => !open && !busy && rest.onClose()}>
      <DialogContent closeLabel={t("close")}>
        <DialogHeader>
          <DialogTitle>
            {t("tunnelDeleteTitle").replace("{name}", resource.name)}
          </DialogTitle>
          <DialogDescription>
            {t(isGRE(resource) ? "greDeleteSaved" : "reverseDeleteSaved")}
          </DialogDescription>
        </DialogHeader>
        <GreDependents blocked list={riders} />
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={rest.onClose}>
            {t("cancel")}
          </Button>
          <Button
            variant="destructive"
            disabled={busy || riders.length > 0}
            onClick={() =>
              void submit({
                action: isGRE(resource) ? "gre-delete" : "reverse-delete",
                service: resource.id,
              })
            }
          >
            {t(busy ? "working" : "delete")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function ProtectTunnel({
  resource,
  settings,
  ...rest
}: Props & { settings?: HealthSettings }) {
  const t = useT();
  const { busy, submit } = useAsk(rest);
  const [protect, setProtect] = useState(() =>
    protectionOf(settings, resource.id),
  );
  return (
    <Dialog open onOpenChange={(open) => !open && !busy && rest.onClose()}>
      <DialogContent closeLabel={t("close")} className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>
            {t("protectTitle")} · <bdi>{resource.name}</bdi>
          </DialogTitle>
          <DialogDescription>{t("protectHelp")}</DialogDescription>
        </DialogHeader>
        <ProtectionFields
          settings={settings}
          value={protect}
          onChange={setProtect}
        />
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={rest.onClose}>
            {t("cancel")}
          </Button>
          <Button
            disabled={busy}
            onClick={() =>
              void submit({
                action: "health-protect",
                selected: [{ id: resource.id, revision: "" }],
                protect,
              })
            }
          >
            {t(busy ? "working" : "save")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
