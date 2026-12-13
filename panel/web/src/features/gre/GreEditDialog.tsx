import { useState } from "react";
import { SlidersHorizontal, Waypoints } from "lucide-react";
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
import { FormSection } from "@/components/FormSection";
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
import { GreLinkFields } from "./GreLinkFields";
import { MtuSection } from "./MtuSection";
import { GreOptionsFields, type GreOptionValues } from "./GreOptions";

/**
 * Edits one tunnel: display name, both public IPs, MTU and its options
 * (return route, GRE over UDP). Each is a separate operation; only what
 * changed is sent.
 */
export function GreEditDialog({
  resource,
  addresses,
  run,
  onClose,
}: {
  resource: Resource;
  /** This server's addresses, offered beside its field. */
  addresses: string[];
  run: (request: unknown) => Promise<void>;
  onClose: () => void;
}) {
  const t = useT();
  const id = greId(resource);
  const [name, setName] = useState(resource.name);
  const [remote, setRemote] = useState(resource.remote ?? "");
  const [bind, setBind] = useState(resource.bind ?? "");
  const [mtu, setMtu] = useState(resource.mtu ?? DEFAULT_MTU);
  const [mtuPicked, setMtuPicked] = useState(false);
  const [options, setOptions] = useState<GreOptionValues>({
    returnRoute: Boolean(resource.return_route),
    fou: Boolean(resource.fou_port),
    port: resource.fou_port || defaultFouPort(id),
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const limit = maxMtu(remote);
  const nameChanged = name.trim() !== resource.name;
  // A tunnel without a saved MTU shows the default; leaving it is no change.
  const tunnelChanged =
    remote !== resource.remote ||
    bind !== resource.bind ||
    (mtuPicked && mtu !== resource.mtu);
  const fouPort = options.fou ? options.port : 0;
  const optionsChanged =
    options.returnRoute !== Boolean(resource.return_route) ||
    fouPort !== (resource.fou_port ?? 0);
  const fou = options.fou ? fouProblem(remote, mtu, options.port) : "";
  // Each problem is shown at its own field; any of them keeps Save off.
  const mtuProblem =
    mtu < 1280 || mtu > limit
      ? t("greMtuRange").replace("{max}", String(limit))
      : fou === "mtu"
        ? t("greFouMtu").replace("{max}", String(FOU_MAX_MTU))
        : "";
  const fouNote =
    fou === "v6" ? t("greFouV4") : fou === "port" ? t("greFouPortRange") : "";
  const problem =
    !addressValid(remote) ||
    !addressValid(bind) ||
    Boolean(mtuProblem || fouNote);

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
      <DialogContent closeLabel={t("close")} className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>
            {t("greEdit")} · <bdi>{resource.name}</bdi>
          </DialogTitle>
          <DialogDescription>{t("greEditHelp")}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          <form
            id="gre-edit"
            className="form-sections"
            onSubmit={(e) => {
              e.preventDefault();
              if (!problem) void save();
            }}
          >
            <FormSection
              icon={<Waypoints />}
              title={t("greSectionEnds")}
              description={t("greEditEndsHelp")}
            >
              <TextField
                id="gre-edit-name"
                label={t("renameDisplay")}
                value={name}
                maxLength={40}
                pattern="[a-zA-Z0-9][a-zA-Z0-9_. \-]{0,39}"
                onChange={(event) => setName(event.target.value)}
              />
              <GreLinkFields
                id="gre-edit"
                tunnel={id}
                role={resource.role === "iran" ? "iran" : "kharej"}
                bind={bind}
                remote={remote}
                addresses={addresses}
                disabled={busy}
                onBind={setBind}
                onRemote={setRemote}
              />
            </FormSection>
            <MtuSection
              description={t("greEditMtuHelp")}
              id="gre-edit-mtu"
              value={mtu}
              max={options.fou ? Math.min(limit, FOU_MAX_MTU) : limit}
              current={resource.mtu}
              error={mtuProblem}
              disabled={busy}
              onChange={(next) => {
                setMtu(next);
                setMtuPicked(true);
              }}
            />
            <FormSection
              icon={<SlidersHorizontal />}
              title={t("greOptions")}
              description={t("greOptionsHelp")}
            >
              <GreOptionsFields
                value={options}
                error={fouNote}
                onChange={setOptions}
                disabled={busy}
              />
            </FormSection>
          </form>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={onClose}>
            {t("cancel")}
          </Button>
          <Button type="submit" form="gre-edit" disabled={busy || problem}>
            {t(busy ? "working" : "save")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
