import { useMemo, useState } from "react";
import { Cpu, Gauge } from "lucide-react";
import { FormSection } from "@/components/FormSection";
import { Alert, AlertDescription } from "@/components/ui/alert";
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
import type { Inventory, Resource } from "@/lib/api";
import { errorMessage, useT } from "@/lib/i18n";
import { useDiscardChanges } from "@/lib/use-discard-changes";
import { EngineCards } from "../EngineCards";
import { FrpOptions } from "./FrpOptions";
import { ModeCards } from "../ModeCards";
import { PeerCodeField } from "../PeerCodeField";
import { hexToken, matchingPreset, normalTransport } from "../engines";
import {
  copyOf,
  newReverse,
  reverseChanges,
  reverseId,
  savedValue,
  type ReverseStart,
  type SavedReverse,
} from "./draft";
import { EditReview, NewReview } from "./ReverseReview";
import { ServerSection } from "./ServerSection";
import { ServiceSection } from "./ServiceSection";
import { useReverseDraft } from "./use-reverse-draft";

/** Where the form starts: a new tunnel, a copy of one, or one to change. */
export type ReverseTask =
  | { kind: "new"; start?: ReverseStart }
  | { kind: "copy"; saved: SavedReverse }
  | { kind: "edit"; saved: SavedReverse; resource: Resource };

function startingValue(task: ReverseTask, inventory: Inventory) {
  if (task.kind === "edit") return savedValue(task.saved);
  const token = hexToken(crypto.getRandomValues(new Uint8Array(32)));
  if (task.kind === "copy") return copyOf(task.saved, token);
  return newReverse(task.start, {
    installed: new Set(
      inventory.components.filter((c) => c.installed).map((c) => c.id),
    ),
    presets: inventory.presets || [],
    address: inventory.host.addresses.find((ip) => !ip.includes(":")) || "",
    token,
  });
}

/**
 * One reverse tunnel on this server, as a few small questions: which engine,
 * how the servers talk (measured presets first), this server's part and, where
 * the engine sets it here, the service. An edit asks the same questions; only
 * the technical name and this server's role stay.
 */
export function ReverseForm({
  inventory,
  task,
  run,
  onClose,
  onSaved,
}: {
  inventory: Inventory;
  task: ReverseTask;
  run: (request: unknown) => Promise<void>;
  onClose: () => void;
  /** The saved tunnel, and whether its other end needs something now. */
  onSaved: (id: string, peer: boolean) => void;
}) {
  const t = useT();
  const installed = useMemo(
    () =>
      new Set(inventory.components.filter((c) => c.installed).map((c) => c.id)),
    [inventory.components],
  );
  const presets = inventory.presets || [];
  const edit = task.kind === "edit" ? task : undefined;
  const [saved] = useState(() => edit && savedValue(edit.saved));
  const draft = useReverseDraft(
    () => startingValue(task, inventory),
    presets,
    saved,
  );
  const { change } = draft;
  const value = {
    ...draft.value,
    wire:
      draft.value.engine === "frp" && draft.value.role === "destination"
        ? draft.value.wire
        : undefined,
    metrics_port:
      draft.value.engine === "frp" ? draft.value.metrics_port : undefined,
  };
  const [display, setDisplay] = useState(edit?.resource.name ?? "");
  const renamed = Boolean(edit) && display.trim() !== edit?.resource.name;
  const changes = saved ? reverseChanges(saved, value, t) : [];
  const [busy, setBusy] = useState(false);
  const [review, setReview] = useState(false);
  const [error, setError] = useState("");
  const { requestClose, confirmation } = useDiscardChanges(
    renamed || JSON.stringify(value) !== JSON.stringify(draft.baseline),
    onClose,
  );
  const enginePresets = presets.filter((p) => p.engine === value.engine);
  const ready = installed.has(value.engine);
  const name = value.name || `tunnel-${value.public}`;
  // Some ends pass whatever the other one asks for and do not save a protocol.
  const protocolThere =
    edit?.saved.unknown?.includes("protocol") &&
    value.engine === saved?.engine &&
    value.transport === saved.transport;

  function next() {
    // The two ports differ; the field says so.
    if (value.public === value.control) return;
    if (
      value.metrics_port &&
      [value.public, value.local_port, value.control, value.internal].includes(
        value.metrics_port,
      )
    ) {
      setError(t("frpConflict"));
      return;
    }
    if (edit && !renamed && changes.length === 0) {
      setError(t("greNoChange"));
      return;
    }
    setError("");
    setReview(true);
  }
  async function submit() {
    setBusy(true);
    setError("");
    const settings = {
      ...value,
      name,
      transport: normalTransport(value.engine, value.transport),
    };
    try {
      if (edit && renamed)
        await run({
          action: "resource-rename",
          resource_name: {
            id: edit.resource.id,
            revision: edit.resource.revision,
            name: display.trim(),
          },
        });
      if (edit && changes.length)
        await run({
          action: "reverse-update",
          service: edit.resource.id,
          reverse_revision: edit.saved.revision,
          reverse: settings,
        });
      if (!edit) await run({ action: "reverse-create", reverse: settings });
      onSaved(reverseId(settings), !edit || changes.some((c) => c.shared));
    } catch (failure) {
      setError(errorMessage(failure));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Dialog open onOpenChange={(open) => !open && !busy && requestClose()}>
        <DialogContent
          closeLabel={t("close")}
          className="dialog-steady sm:max-w-3xl"
        >
          <DialogHeader>
            <DialogTitle>
              {edit ? (
                <>
                  {t("greEdit")} · <bdi>{edit.resource.name}</bdi>
                </>
              ) : (
                t(task.kind === "copy" ? "reverseCopyTitle" : "reverseNewTitle")
              )}
            </DialogTitle>
            <DialogDescription>
              {t(
                review
                  ? "reviewDesc"
                  : edit
                    ? "reverseEditHelp"
                    : "reverseFormHelp",
              )}
            </DialogDescription>
          </DialogHeader>
          <DialogBody key={review ? "review" : "form"}>
            {error && (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}
            {review && edit ? (
              <EditReview
                changes={changes}
                renamed={renamed ? display.trim() : undefined}
                custom={edit.saved.custom}
                moved={value.engine !== saved?.engine}
              />
            ) : review ? (
              <NewReview value={value} name={name} />
            ) : (
              <form
                id="reverse-form"
                className="form-sections"
                onSubmit={(event) => {
                  event.preventDefault();
                  next();
                }}
              >
                {task.kind !== "copy" && (
                  <PeerCodeField
                    onCode={(code) => {
                      setError("");
                      draft.applyCode(code);
                    }}
                  />
                )}
                <FormSection
                  icon={<Cpu />}
                  title={t("reverseEngine")}
                  description={t("reverseEngineDesc")}
                >
                  <EngineCards
                    value={value.engine}
                    installed={installed}
                    onChange={draft.chooseEngine}
                    run={run}
                  />
                </FormSection>
                <FormSection
                  icon={<Gauge />}
                  title={t("reverseMode")}
                  description={t("reverseModeDesc")}
                >
                  <ModeCards
                    key={value.engine}
                    mode={value}
                    presets={enginePresets}
                    preset={matchingPreset(enginePresets, value)?.id}
                    saved={
                      value.engine === saved?.engine ? saved.transport : ""
                    }
                    fixedProtocol={
                      protocolThere ? t("reverseProtocolThere") : undefined
                    }
                    onPreset={draft.choosePreset}
                    onTransport={draft.chooseTransport}
                    onProtocol={(protocol) => change("protocol", protocol)}
                    onMux={(mux) => change("mux", mux)}
                  />
                </FormSection>
                <ServerSection
                  value={value}
                  saved={saved}
                  display={display}
                  addresses={inventory.host.addresses}
                  change={change}
                  onDisplay={setDisplay}
                />
                <ServiceSection value={value} change={change} />
                {value.engine === "frp" && (
                  <FrpOptions
                    value={value}
                    change={change}
                    verified={inventory.components.some(
                      (c) => c.id === "frp" && c.compatibility === "pinned",
                    )}
                  />
                )}
              </form>
            )}
          </DialogBody>
          <DialogFooter>
            <Button
              variant="outline"
              disabled={busy}
              onClick={() => (review ? setReview(false) : requestClose())}
            >
              {t(review ? "back" : "cancel")}
            </Button>
            {review ? (
              <Button onClick={submit} disabled={busy || !ready}>
                {t(busy ? "working" : "save")}
              </Button>
            ) : (
              <Button type="submit" form="reverse-form" disabled={!ready}>
                {t("review")}
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
      {confirmation}
    </>
  );
}
