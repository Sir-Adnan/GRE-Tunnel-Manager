// The connection editor: three steps (entrance → destinations → protection
// and review) beside a live route map. Every setting is there from the start.
// On phones it is a full-height sheet and the map folds into the summary bar.
import { useCallback, useState } from "react";
import { toast } from "sonner";
import { PoolRoles } from "./PoolRoles";
import { ClipboardCheck } from "lucide-react";
import { FormSection } from "@/components/FormSection";
import { EngineGlyph } from "@/components/shared";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { useLoaded } from "@/features/operations/hooks";
import type { HealthView } from "@/features/operations/types";
import type { Connection, Inventory } from "@/lib/api";
import { FieldErrorsContext } from "@/lib/field-errors";
import { engineName } from "@/lib/format";
import { errorMessage, useT } from "@/lib/i18n";
import { isKernel } from "@/lib/kernel-engines";
import { isHostname, parseSpans, remoteSpans, spanText } from "@/lib/ports";
import { useDiscardChanges } from "@/lib/use-discard-changes";
import { usePanelRoute } from "@/lib/use-panel-route";
import { ProtectionFields } from "../ProtectionFields";
import { protectionOf, sameProtection, type Protection } from "../protection";
import { blocker } from "./checks";
import { PoolDiff } from "./PoolDiff";
import { AffinityPreview } from "./AffinityPreview";
import { MaintenanceNote } from "./Maintenance";
import { ConnectionReview } from "./ConnectionReview";
import { DestinationsStep, type DNSPolicy } from "./DestinationsStep";
import { EntranceStep } from "./EntranceStep";
import { FormFooter } from "./FormFooter";
import { FormMessages } from "./FormMessages";
import { FormSteps } from "./FormSteps";
import { TestResults } from "./PreflightNotes";
import { RouteMap } from "./RouteMap";
import { normalizePool } from "../pool/plan";
import { useConnectionDraft } from "./useConnectionDraft";
import { useConnectionTest } from "./use-connection-test";
import { useFormErrors } from "./use-form-errors";
import { useResolvedHosts } from "./use-resolved-hosts";

type Props = {
  inventory: Inventory;
  engine: string;
  /** Engines offered for a new connection (a filtered Connections page). */
  engines?: string[];
  original?: Connection;
  copy?: Connection;
  onClose: () => void;
  onSubmit: (request: unknown) => Promise<void>;
  /** After a successful save: the edited ID, or the IDs that existed before a create. */
  onSaved?: (saved: { id?: string; known: string[] }) => void;
};

const steps = ["stepEntrance", "stepDestinations", "stepProtection"] as const;

export function ConnectionForm({
  inventory,
  engine,
  engines,
  original,
  copy,
  onClose,
  onSubmit,
  onSaved,
}: Props) {
  const t = useT();
  const { navigate } = usePanelRoute();
  const draft = useConnectionDraft({ inventory, engine, original, copy });
  const { value, installed } = draft;
  // A saved connection or a copy is complete: every step opens and saves.
  const complete = Boolean(original || copy);
  const [step, setStep] = useState(0);
  const [reached, setReached] = useState(complete ? steps.length - 1 : 0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  // A failed save is explained; a hint of the form stays a plain alert.
  const [failure, setFailure] = useState("");
  const { formRef, ...fields } = useFormErrors(draft.setAdvancedTab);
  const [known] = useState(() => inventory.connections.map((c) => c.id));

  const kernel = isKernel(value.engine);
  const health = useLoaded<HealthView>("health", () => 0).value;
  const saved = protectionOf(health?.settings, original?.id);
  // A pool that moves from a relay into the kernel gets the failover a new
  // kernel forward has: nothing else checks its destinations there.
  const moved = Boolean(original && original.engine !== value.engine);
  const initial =
    moved && kernel && !isKernel(original!.engine)
      ? { ...saved, failover: saved.monitor }
      : saved;
  const [chosen, setChosen] = useState<Protection>();
  const current = chosen || initial;
  const observe =
    current.check?.method === "passive" || current.check?.method === "hybrid";
  const protect: Protection =
    observe && value.engine !== "nftables"
      ? { ...current, check: { method: "auto" } }
      : current;
  const [safeMinutes, setSafeMinutes] = useState(0);

  const { resolved, resolve } = useResolvedHosts(
    inventory,
    value.bind.includes(":") ? 6 : 4,
  );
  const firstHost = value.targets.find((x) => isHostname(x.ip))?.ip;
  const stored = inventory.dns?.find((n) => n.name === firstHost);
  const [policy, setPolicy] = useState<DNSPolicy>();
  const dnsPolicy: DNSPolicy = policy || {
    every: stored?.every ?? 0,
    mode: stored?.mode || "all",
  };
  const test = useConnectionTest(value, resolved);
  const { requestClose, confirmation } = useDiscardChanges(
    (draft.dirty || !sameProtection(protect, initial) || safeMinutes > 0) &&
      !busy,
    onClose,
  );
  // The first result scrolls into view; later runs update it in place.
  const revealResults = useCallback(
    (node: HTMLDivElement | null) =>
      node?.scrollIntoView({ block: "center", behavior: "smooth" }),
    [],
  );

  const remote = remoteSpans(
    parseSpans(value.ports, kernel).spans,
    value.port_mode || "",
    value.remote_ports || "",
    value.targets[0]?.port || 0,
  );
  const portText =
    value.port_mode === "same"
      ? t("portModeSameShort")
      : remote.spans.map(spanText).join(", ") || "—";
  // A domain counts as each of its addresses when all of them are used.
  const destinationCount = value.targets.reduce(
    (sum, { ip }) =>
      sum +
      (isHostname(ip) && dnsPolicy.mode === "all"
        ? Math.max(1, resolved[ip]?.length || 1)
        : 1),
    0,
  );
  // Such a domain balances even with one row: save the method the
  // destinations step shows instead of "single".
  const selectedMethod: Connection =
    destinationCount > 1 &&
    value.strategy === "single" &&
    draft.capability.strategies.length > 1
      ? { ...value, strategy: draft.capability.strategies[1] }
      : value;
  const final = normalizePool(selectedMethod);
  const unresolved = value.targets.some(
    ({ ip }) =>
      isHostname(ip) && (resolved[ip] === null || resolved[ip]?.length === 0),
  );

  function open(index: number) {
    setError("");
    fields.clear();
    setStep(index);
    setReached((last) => Math.max(last, index));
  }
  /** Leaves the open step; going forward needs its fields to be right. */
  function go(index: number) {
    if (index > step) {
      if (!fields.valid()) return;
      if (step === 1 && unresolved) return setError(t("dnsNoAddressBlock"));
      const blocked = blocker(value);
      if (blocked?.step === step) return setError(t(blocked.message));
    }
    open(index);
  }
  async function runTest() {
    if (!fields.valid()) return;
    setError("");
    try {
      await test.runAll();
    } catch (e) {
      setError(errorMessage(e));
    }
  }
  function save() {
    if (!fields.valid()) return;
    // Another engine can make a value on another step unusable.
    const blocked = unresolved
      ? { step: 1, message: "dnsNoAddressBlock" }
      : blocker(value);
    if (blocked) {
      if (blocked.step !== step) open(blocked.step);
      // Said at the destinations already: show that instead of repeating it.
      if (blocked.message === "mixedFamilies")
        return void requestAnimationFrame(() =>
          document
            .getElementById("mixed-families")
            ?.scrollIntoView({ block: "center" }),
        );
      return setError(t(blocked.message));
    }
    void submit();
  }

  /** The refresh choices of the domains, saved after the connection itself. */
  async function saveDomainPolicy() {
    const { every, mode } = dnsPolicy;
    for (const name of new Set(
      value.targets.map((x) => x.ip).filter(isHostname),
    )) {
      const before = inventory.dns?.find((n) => n.name === name);
      if (every === (before?.every ?? 0) && mode === (before?.mode ?? "all"))
        continue;
      await onSubmit({
        action: "dns-policy",
        dns: { policy: { name, every, mode } },
      });
    }
  }
  async function submit() {
    setBusy(true);
    setError("");
    setFailure("");
    try {
      const connection: Connection = { ...final };
      delete connection.resolved;
      await onSubmit({
        action: original ? "update" : "create",
        connection,
        ...(original
          ? { selected: [{ id: original.id, revision: original.revision }] }
          : {}),
        ...(!original || moved || !sameProtection(protect, saved)
          ? { protect }
          : {}),
        ...(safeMinutes ? { safe_minutes: safeMinutes } : {}),
      });
      // Enabled connections open their Check tab: the live path and checks.
      if (final.enabled) onSaved?.({ id: original?.id, known });
      try {
        await saveDomainPolicy();
      } catch {
        toast.warning(t("savedDNSPolicyFailed"));
      }
      onClose();
    } catch (e) {
      setFailure(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Dialog open onOpenChange={(open) => !open && !busy && requestClose()}>
        <DialogContent
          closeLabel={t("close")}
          className="connection-editor dialog-steady sm:max-w-5xl"
          onEscapeKeyDown={(event) => busy && event.preventDefault()}
        >
          <DialogHeader>
            <div className="flex items-center gap-3">
              <span className="engine-icon is-primary">
                <EngineGlyph engine={value.engine} />
              </span>
              <div className="min-w-0">
                <DialogTitle>
                  {t(
                    original
                      ? "edit"
                      : copy
                        ? "duplicateConnection"
                        : "newConnection",
                  )}
                </DialogTitle>
                <DialogDescription>
                  <bdi>{original?.name || engineName(value.engine)}</bdi> ·{" "}
                  {inventory.host.hostname}
                </DialogDescription>
              </div>
            </div>
            <FormSteps
              steps={steps}
              step={step}
              reached={reached}
              onStep={go}
            />
          </DialogHeader>
          <DialogBody key={step}>
            <div className="connection-editor-grid">
              <div className="min-w-0">
                <FormMessages
                  error={error}
                  failure={failure}
                  summary={fields.summary}
                  installed={Boolean(installed)}
                  onField={fields.focus}
                  onClose={onClose}
                />
                <FieldErrorsContext.Provider value={fields.errors}>
                  <form
                    ref={formRef}
                    id="connection-form"
                    noValidate
                    onInput={(event) =>
                      fields.edited(event.target as HTMLInputElement)
                    }
                    onSubmit={(event) => {
                      event.preventDefault();
                      if (complete || step === steps.length - 1) save();
                      else go(step + 1);
                    }}
                  >
                    {step === 0 && (
                      <EntranceStep
                        portCheck={test.ports}
                        draft={draft}
                        inventory={inventory}
                        engines={engines}
                        editing={Boolean(original)}
                      />
                    )}
                    {step === 1 && (
                      <DestinationsStep
                        draft={draft}
                        inventory={inventory}
                        onCheck={test.check}
                        answersOf={test.answersOf}
                        resolved={resolved}
                        onResolve={(host) => void resolve(host)}
                        policy={dnsPolicy}
                        ttl={stored?.ttl}
                        onPolicy={setPolicy}
                        portText={portText}
                      />
                    )}
                    {step === 2 && (
                      <div className="form-sections">
                        {test.tested && (
                          <div ref={revealResults}>
                            <TestResults
                              engine={value.engine}
                              ports={test.ports}
                              targets={test.targets}
                              unresolved={test.unresolved}
                            />
                          </div>
                        )}
                        <ProtectionFields
                          connection={value}
                          settings={health?.settings}
                          conntrackCLI={
                            health?.conntrack_cli ?? health?.host?.conntrack_cli
                          }
                          value={protect}
                          onChange={setChosen}
                          failoverEligible={
                            kernel &&
                            destinationCount > 1 &&
                            protect.check?.method !== "passive"
                          }
                          failoverHint={
                            protect.check?.method === "passive"
                              ? t("probePassiveHint")
                              : kernel
                                ? undefined
                                : t("protectFailoverRelay")
                          }
                          safeMinutes={safeMinutes}
                          onSafeMinutes={setSafeMinutes}
                          onAdvanced={() =>
                            navigate("health", { settings: "1" })
                          }
                        />
                        <FormSection
                          icon={<ClipboardCheck />}
                          title={t("sectionReview")}
                          description={t("sectionReviewHelp")}
                        >
                          <PoolRoles
                            value={final}
                            automatic={
                              Boolean(
                                health?.settings.enabled ||
                                protect.enable_health,
                              ) &&
                              protect.monitor &&
                              protect.failover
                            }
                          />
                          <MaintenanceNote value={final} />
                          {original?.engine === "nftables" && (
                            <PoolDiff before={original} value={final} />
                          )}
                          <AffinityPreview value={final} before={original} />
                          <ConnectionReview value={final} resolved={resolved} />
                        </FormSection>
                      </div>
                    )}
                  </form>
                </FieldErrorsContext.Provider>
              </div>
              <div className="connection-editor-aside">
                <RouteMap
                  value={value}
                  hostname={inventory.host.hostname}
                  resolved={Object.fromEntries(
                    Object.entries(resolved).map(([name, addresses]) => [
                      name,
                      addresses === null ? [] : addresses,
                    ]),
                  )}
                  protection={protect}
                  healthOn={
                    Boolean(health?.settings.enabled) || protect.enable_health
                  }
                  safeMinutes={safeMinutes}
                />
              </div>
            </div>
          </DialogBody>
          <FormFooter
            value={value}
            step={step}
            next={steps[step + 1]}
            saveNow={complete}
            installed={Boolean(installed)}
            busy={busy}
            testing={test.running}
            onTest={() => void runTest()}
            onNext={() => go(step + 1)}
            onBack={() => (step ? open(step - 1) : requestClose())}
          />
        </DialogContent>
      </Dialog>
      {confirmation}
    </>
  );
}
