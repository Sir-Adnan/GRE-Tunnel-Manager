// Edits a tunnel on both of its servers at once. The form has what both ends
// must agree on; the footer says what changes and the hub does the rest: when
// one server refuses, the other goes back to what it was.
import { useContext, useState } from "react";
import { Cable, Check, Gauge, Network, Sparkles } from "lucide-react";
import { AddressPicks } from "@/components/AddressPicks";
import { FormSection } from "@/components/FormSection";
import { TextField } from "@/components/shared";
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
import { FieldGroup } from "@/components/ui/field";
import { MtuPicker } from "@/features/gre/MtuPicker";
import { EditReview } from "@/features/reverse/form/ReverseReview";
import { REVERSE_ENGINE_ORDER, targetOn } from "@/features/reverse/engines";
import type { Preset } from "@/lib/api";
import { engineName } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { PairMethodCards, PairModeCards } from "../PairMethod";
import { missingOn } from "../pair-model";
import type { Node } from "../types";
import { usePairMode } from "../use-pair-mode";
import {
  canComplete,
  linkChanges,
  linkDraft,
  linkProblem,
  mtuLimit,
  nameValid,
  takenLinkPort,
  type LinkDraft,
} from "./link-edit";
import {
  blockText,
  isGRELink,
  linkBlock,
  missingSide,
  sidesOf,
  type ServerLink,
} from "./link-model";

export function LinkEditor({
  link,
  nodes,
  suggestedMtu,
  submit,
  onClose,
}: {
  link: ServerLink;
  nodes: Node[];
  /** A measured path MTU to start from. */
  suggestedMtu?: number;
  /** Queues the job and answers what went wrong, or "". */
  submit: (link: ServerLink, draft: LinkDraft) => Promise<string>;
  onClose: () => void;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const gre = isGRELink(link);
  const missing = missingSide(link);
  const [draft, setDraft] = useState<LinkDraft>(() => ({
    ...linkDraft(link),
    ...(suggestedMtu ? { mtu: String(suggestedMtu) } : {}),
  }));
  const [step, setStep] = useState<"form" | "review">("form");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const presets = (nodes.find((n) => n.local)?.inventory?.presets ??
    []) as Preset[];
  const { mode, setMode, chooseKind } = usePairMode(presets, {
    kind: link.engine,
    transport: draft.transport,
    protocol: draft.protocol,
  });
  const next: LinkDraft = gre
    ? draft
    : {
        ...draft,
        kind: mode.kind,
        transport: mode.transport,
        protocol: mode.protocol,
      };
  const set = (key: keyof LinkDraft) => (value: string) => {
    setError("");
    setDraft((old) => ({ ...old, [key]: value }));
  };
  const changes = linkChanges(link, next, t);
  const renamed = next.name.trim() !== link.name;
  const problem = linkProblem(link, next);
  const taken = takenLinkPort(link, next);
  const blocked = blockText(linkBlock(link), t);
  const incomplete = !!missing && !canComplete(link);
  const servers = sidesOf(link).map((s) => s.node);
  // The engine it runs on now is there, whatever an old report says.
  const installs =
    gre || (next.kind === link.engine && !missing)
      ? []
      : missingOn(next.kind, servers);
  const nothing = !changes.length && !renamed && !missing;
  const hint =
    blocked ||
    (incomplete && t("linkCannotComplete")) ||
    (problem && t(`linkProblem_${problem}`)) ||
    (taken !== undefined && t("connectPortTaken")) ||
    (nothing && t("linkNothing")) ||
    t(missing ? "linkCompleteHelp" : "linkEditSafe");
  const ready =
    !blocked &&
    !incomplete &&
    !problem &&
    taken === undefined &&
    !nothing &&
    !busy;
  async function save() {
    setBusy(true);
    setError("");
    const failed = await submit(link, { ...next, name: next.name.trim() });
    if (failed) {
      setError(failed);
      setStep("form");
      setBusy(false);
    }
  }
  const address = (key: "address" | "exitAddress", server: Node) => (
    <div className="checked-field">
      <TextField
        id={`link-${key}`}
        label={t(
          key === "address"
            ? "connectAddress"
            : gre
              ? "linkExitAddress"
              : "connectAddress",
        )}
        dir="ltr"
        value={draft[key]}
        required
        autoComplete="off"
        spellCheck={false}
        onChange={(e) => set(key)(e.target.value.trim())}
      />
      <AddressPicks
        value={draft[key]}
        addresses={server.inventory?.host.addresses ?? []}
        onPick={set(key)}
      />
    </div>
  );
  const port = (
    key: "public" | "control" | "servicePort",
    label: string,
    error?: string,
  ) => (
    <TextField
      id={`link-${key}`}
      label={t(label)}
      type="number"
      inputMode="numeric"
      dir="ltr"
      min={1}
      max={65535}
      value={draft[key]}
      error={error}
      required
      onChange={(e) => set(key)(e.target.value)}
    />
  );
  const portError = (value: string) =>
    taken !== undefined && Number(value) === taken
      ? t("connectPortTaken")
      : undefined;
  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent closeLabel={t("close")} className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>
            {t(missing ? "linkCompleteTitle" : "linkEditTitle")} ·{" "}
            <bdi>{link.name}</bdi>
          </DialogTitle>
          <DialogDescription>
            {t(step === "review" ? "linkReviewHelp" : "linkEditHelp")
              .replace("{a}", link.entrance.node.name)
              .replace("{b}", link.exit.node.name)}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          {error && (
            <Alert variant="destructive" role="alert">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          {step === "review" ? (
            <EditReview
              changes={changes}
              renamed={renamed ? next.name.trim() : undefined}
              moved={!gre && next.kind !== link.engine}
            />
          ) : (
            <form
              id="link-form"
              className="flex flex-col gap-4"
              onSubmit={(event) => {
                event.preventDefault();
                if (!ready) return;
                // With nothing to compare there is nothing to look over.
                if (changes.length) setStep("review");
                else void save();
              }}
            >
              {!gre && (
                <>
                  <FormSection
                    icon={<Sparkles />}
                    title={t("pairMethod")}
                    description={t("linkMethodDesc")}
                  >
                    <PairMethodCards
                      name="link-kind"
                      value={mode.kind}
                      kinds={REVERSE_ENGINE_ORDER}
                      servers={servers}
                      onChange={chooseKind}
                    />
                  </FormSection>
                  <FormSection
                    icon={<Gauge />}
                    title={t("reverseMode")}
                    description={t("reverseModeDesc")}
                  >
                    <PairModeCards
                      mode={mode}
                      presets={presets}
                      onChange={setMode}
                    />
                  </FormSection>
                </>
              )}
              <FormSection
                icon={gre ? <Cable /> : <Network />}
                title={t(gre ? "pairTunnel" : "pairPortsService")}
                description={t(
                  gre
                    ? "linkGreDesc"
                    : targetOn(next.kind) === "entrance"
                      ? "pairServiceOnEntrance"
                      : "pairServiceDesc",
                )}
              >
                <FieldGroup columns>
                  <div className="sm:col-span-2">
                    <TextField
                      id="link-name"
                      label={t("name")}
                      description={t("linkNameHelp")}
                      value={draft.name}
                      maxLength={40}
                      error={
                        renamed && !nameValid(draft.name)
                          ? t("linkProblem_name")
                          : undefined
                      }
                      onChange={(e) => set("name")(e.target.value)}
                    />
                  </div>
                  {gre ? (
                    <>
                      {address("address", link.entrance.node)}
                      {address("exitAddress", link.exit.node)}
                      <MtuPicker
                        id="link-mtu"
                        className="sm:col-span-2"
                        value={Number(draft.mtu)}
                        max={mtuLimit(draft)}
                        current={link.entrance.end?.mtu}
                        measured={suggestedMtu}
                        onChange={(mtu) => set("mtu")(String(mtu))}
                      />
                    </>
                  ) : (
                    <>
                      <div className="sm:col-span-2">
                        {address("address", link.entrance.node)}
                      </div>
                      {port(
                        "public",
                        "pairPublicPort",
                        portError(draft.public),
                      )}
                      {port(
                        "control",
                        "pairControlPort",
                        portError(draft.control),
                      )}
                      <TextField
                        id="link-service-ip"
                        label={t("pairServiceIP")}
                        dir="ltr"
                        value={draft.serviceIP}
                        required
                        onChange={(e) => set("serviceIP")(e.target.value)}
                      />
                      {port("servicePort", "pairServicePort")}
                    </>
                  )}
                </FieldGroup>
              </FormSection>
              {installs.length > 0 && (
                <Alert>
                  <AlertDescription>
                    {t("pairInstallNote")
                      .replace("{engine}", engineName(next.kind))
                      .replace(
                        "{servers}",
                        new Intl.ListFormat(locale).format(
                          installs.map((n) => n.name),
                        ),
                      )}
                  </AlertDescription>
                </Alert>
              )}
            </form>
          )}
        </DialogBody>
        <DialogFooter layout="summary">
          <p className="min-w-0 flex-1 text-xs leading-5 text-muted-foreground">
            {step === "review" ? t("linkEditSafe") : hint}
          </p>
          <div className="flex shrink-0 gap-2">
            {step === "review" ? (
              <>
                <Button
                  variant="outline"
                  disabled={busy}
                  onClick={() => setStep("form")}
                >
                  {t("back")}
                </Button>
                <Button disabled={busy} onClick={() => void save()}>
                  <Check data-icon="inline-start" />
                  {t(busy ? "working" : "linkSaveBoth")}
                </Button>
              </>
            ) : (
              <>
                <Button variant="outline" disabled={busy} onClick={onClose}>
                  {t("cancel")}
                </Button>
                <Button type="submit" form="link-form" disabled={!ready}>
                  {t(
                    busy
                      ? "working"
                      : changes.length
                        ? "linkReview"
                        : missing
                          ? "linkComplete"
                          : "save",
                  )}
                </Button>
              </>
            )}
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
