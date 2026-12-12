import { useState } from "react";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { FieldGroup } from "@/components/ui/field";
import { TextField } from "@/components/shared";
import { errorMessage, useT } from "@/lib/i18n";
import type { Resource } from "@/lib/api";
import {
  FOU_MAX_MTU,
  addressValid,
  defaultFouPort,
  fouProblem,
  greId,
  maxMtu,
} from "./model";
import { DEFAULT_MTU } from "./mtu";
import { MtuPicker } from "./MtuPicker";
import { GreOptionsFields, type GreOptionValues } from "./GreOptions";

/**
 * Edits one tunnel: display name, both public IPs, MTU and its options
 * (return route, GRE over UDP). Each is a separate operation; only what
 * changed is sent.
 */
export function GreEditDialog({
  resource,
  run,
  onClose,
}: {
  resource: Resource;
  run: (request: unknown) => Promise<void>;
  onClose: () => void;
}) {
  const t = useT();
  const id = greId(resource);
  const [name, setName] = useState(resource.name);
  const [remote, setRemote] = useState(resource.remote ?? "");
  const [bind, setBind] = useState(resource.bind ?? "");
  const [mtu, setMtu] = useState(resource.mtu ?? DEFAULT_MTU);
  const [options, setOptions] = useState<GreOptionValues>({
    returnRoute: Boolean(resource.return_route),
    fou: Boolean(resource.fou_port),
    port: resource.fou_port || defaultFouPort(id),
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const limit = maxMtu(remote);
  const nameChanged = name.trim() !== resource.name;
  const tunnelChanged =
    remote !== resource.remote ||
    bind !== resource.bind ||
    mtu !== resource.mtu;
  const fouPort = options.fou ? options.port : 0;
  const optionsChanged =
    options.returnRoute !== Boolean(resource.return_route) ||
    fouPort !== (resource.fou_port ?? 0);
  const fou = options.fou ? fouProblem(remote, mtu, options.port) : "";
  const problem =
    !addressValid(remote) || !addressValid(bind)
      ? t("greAddressInvalid")
      : mtu < 1280 || mtu > limit
        ? t("greMtuRange").replace("{max}", String(limit))
        : fou === "v6"
          ? t("greFouV4")
          : fou === "mtu"
            ? t("greFouMtu").replace("{max}", String(FOU_MAX_MTU))
            : fou === "port"
              ? t("greFouPortRange")
              : "";

  async function save() {
    if (!nameChanged && !tunnelChanged && !optionsChanged) {
      setError(t("greNoChange"));
      return;
    }
    setBusy(true);
    setError("");
    try {
      // Rename first: its revision belongs to the current unit, and the
      // engine moves the name along when the tunnel change rewrites it.
      if (nameChanged) {
        await run({
          action: "resource-rename",
          resource_name: {
            id: resource.id,
            revision: resource.revision,
            name: name.trim(),
          },
        });
      }
      // Turning UDP off first lets a larger MTU through; otherwise the
      // tunnel change goes first so a lowered MTU is in place for UDP.
      const optionsFirst = Boolean(resource.fou_port) && !options.fou;
      const sendOptions = () =>
        run({
          action: "gre-options",
          gre_options: {
            id,
            return_route: options.returnRoute,
            fou_port: fouPort,
          },
        });
      if (optionsChanged && optionsFirst) await sendOptions();
      if (tunnelChanged) {
        await run({ action: "gre-update", gre: { id, remote, bind, mtu } });
      }
      if (optionsChanged && !optionsFirst) await sendOptions();
      onClose();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent closeLabel={t("close")} className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>
            {t("greEdit")} · <bdi>{resource.name}</bdi>
          </DialogTitle>
          <DialogDescription>{t("greEditHelp")}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          {error && (
            <Alert>
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          <form
            id="gre-edit"
            onSubmit={(e) => {
              e.preventDefault();
              if (!problem) void save();
            }}
          >
            <FieldGroup>
              <TextField
                id="gre-edit-name"
                label={t("renameDisplay")}
                value={name}
                maxLength={40}
                pattern="[a-zA-Z0-9][a-zA-Z0-9_. \-]{0,39}"
                onChange={(e) => setName(e.target.value)}
              />
              <div className="grid gap-4 sm:grid-cols-2">
                <TextField
                  id="gre-edit-bind"
                  label={t("greLocalIP")}
                  dir="ltr"
                  value={bind}
                  required
                  onChange={(e) => setBind(e.target.value.trim())}
                />
                <TextField
                  id="gre-edit-remote"
                  label={t("peerIP")}
                  dir="ltr"
                  value={remote}
                  required
                  onChange={(e) => setRemote(e.target.value.trim())}
                />
              </div>
              <MtuPicker
                id="gre-edit-mtu"
                value={mtu}
                max={options.fou ? Math.min(limit, FOU_MAX_MTU) : limit}
                current={resource.mtu}
                disabled={busy}
                onChange={setMtu}
              />
              <GreOptionsFields
                value={options}
                onChange={setOptions}
                disabled={busy}
              />
              {problem && (
                <p role="alert" className="text-sm text-destructive">
                  {problem}
                </p>
              )}
            </FieldGroup>
          </form>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={onClose}>
            {t("cancel")}
          </Button>
          <Button
            type="submit"
            form="gre-edit"
            disabled={busy || Boolean(problem)}
          >
            {t(busy ? "working" : "save")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
