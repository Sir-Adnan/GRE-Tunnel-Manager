import { useMemo, useState } from "react";
import { Cpu, DoorOpen, Gauge, KeyRound, Server, Target } from "lucide-react";
import { CopyButton } from "@/components/CopyButton";
import { FormSection } from "@/components/FormSection";
import { OptionCards } from "@/components/OptionCards";
import { Address, TextField } from "@/components/shared";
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
import { errorMessage, useT } from "@/lib/i18n";
import { engineName } from "@/lib/format";
import type { Inventory, Preset } from "@/lib/api";
import { useDiscardChanges } from "@/lib/use-discard-changes";
import { EngineCards } from "./EngineCards";
import {
  controlProtocol,
  engineDefaults,
  hexToken,
  isReverseEngine,
  matchingPreset,
  normalTransport,
  preferredEngine,
  presetSetsProtocol,
  protocolFor,
  targetOn,
  transportLabel,
  type ReverseEngine,
} from "./engines";
import { ModeCards } from "./ModeCards";
import { PeerSettings } from "./PeerSettings";
import { PortNote } from "@/features/connections/PreflightNotes";
import { usePortCheck } from "@/features/connections/use-preflight";

/** What the scenario wizard hands over: an engine, a preset, a protocol. */
export type ReverseStart = {
  engine?: string;
  preset?: string;
  protocol?: string;
};

const newToken = () => hexToken(crypto.getRandomValues(new Uint8Array(32)));

/**
 * A new reverse tunnel on this server, as a few small questions: which
 * engine, how the servers talk (measured presets first), this server's part
 * and, where the engine sets it here, the service. The review shows what the
 * other server needs, ready to copy.
 */
export function ReverseForm({
  inventory,
  start,
  run,
  onClose,
}: {
  inventory: Inventory;
  start?: ReverseStart;
  run: (request: unknown) => Promise<void>;
  onClose: () => void;
}) {
  const t = useT();
  const installed = useMemo(
    () =>
      new Set(inventory.components.filter((c) => c.installed).map((c) => c.id)),
    [inventory.components],
  );
  const presets = inventory.presets || [];
  const local = inventory.host.addresses.find((ip) => !ip.includes(":")) || "";
  const [reverse, setReverse] = useState(() => {
    const engine =
      start?.engine && isReverseEngine(start.engine)
        ? start.engine
        : preferredEngine(installed);
    const preset = presets.find(
      (p) => p.id === start?.preset && p.engine === engine,
    );
    const defaults = engineDefaults(engine);
    const transport = preset?.transport ?? defaults.transport;
    return {
      engine,
      name: "",
      role: "entrance",
      host: local,
      control: 7000,
      public: 443,
      local_ip: "127.0.0.1",
      local_port: 443,
      protocol: protocolFor(
        engine,
        transport,
        start?.protocol ?? preset?.protocol ?? defaults.protocol,
      ),
      transport,
      mux: preset?.mux ?? defaults.mux,
      token: newToken(),
      group: "tunnel",
      key: "",
      certificate: "",
      internal: 7001,
    };
  });
  const [baseline] = useState(() => JSON.stringify(reverse));
  const [busy, setBusy] = useState(false);
  const { requestClose, confirmation } = useDiscardChanges(
    JSON.stringify(reverse) !== baseline,
    onClose,
  );
  const [review, setReview] = useState(false);
  const [error, setError] = useState("");
  const change = <K extends keyof typeof reverse>(
    key: K,
    value: (typeof reverse)[K],
  ) => setReverse((current) => ({ ...current, [key]: value }));
  const enginePresets = presets.filter((p) => p.engine === reverse.engine);
  const preset = matchingPreset(enginePresets, reverse)?.id;
  const ready = installed.has(reverse.engine);
  const showTarget = targetOn(reverse.engine) === reverse.role;
  // Backhaul's destination only dials the control port.
  const showPublic =
    reverse.engine !== "backhaul" || reverse.role === "entrance";
  const noiseKey =
    reverse.engine === "rathole" &&
    reverse.role === "destination" &&
    normalTransport("rathole", reverse.transport) === "noise";
  const name = reverse.name || `tunnel-${reverse.public}`;
  // Only the entrance listens on these two ports; the destination dials out.
  const listening = reverse.role === "entrance";
  const publicCheck = usePortCheck(
    listening
      ? {
          protocol: reverse.protocol,
          bind: "0.0.0.0",
          ports: String(reverse.public),
        }
      : undefined,
  );
  const controlCheck = usePortCheck(
    listening
      ? {
          protocol: controlProtocol(reverse.engine, reverse.transport),
          bind: "0.0.0.0",
          ports: String(reverse.control),
        }
      : undefined,
  );

  function chooseEngine(engine: ReverseEngine) {
    const defaults = engineDefaults(engine);
    // Start each engine on its first preset, the measured best.
    const first = presets.find((p) => p.engine === engine);
    const transport = first?.transport ?? defaults.transport;
    setReverse((current) => ({
      ...current,
      engine,
      transport,
      mux: first?.mux ?? defaults.mux,
      protocol: protocolFor(
        engine,
        transport,
        first && presetSetsProtocol(presets, first)
          ? (first.protocol ?? current.protocol)
          : current.protocol,
      ),
    }));
  }
  function choosePreset(chosen: Preset) {
    setReverse((current) => {
      const transport = chosen.transport ?? current.transport;
      return {
        ...current,
        transport,
        mux: chosen.mux ?? current.mux,
        protocol: protocolFor(
          current.engine,
          transport,
          presetSetsProtocol(enginePresets, chosen)
            ? (chosen.protocol ?? current.protocol)
            : current.protocol,
        ),
      };
    });
  }
  function chooseTransport(transport: string) {
    setReverse((current) => ({
      ...current,
      transport,
      protocol: protocolFor(current.engine, transport, current.protocol),
    }));
  }
  async function submit() {
    setBusy(true);
    setError("");
    try {
      await run({
        action: "reverse-create",
        reverse: {
          ...reverse,
          name,
          transport: normalTransport(reverse.engine, reverse.transport),
        },
      });
      onClose();
    } catch (failure) {
      setError(errorMessage(failure));
    } finally {
      setBusy(false);
    }
  }

  const summary: [string, string][] = [
    ["method", engineName(reverse.engine)],
    ["name", name],
    ["role", t(reverse.role === "entrance" ? "entrance" : "destinationRole")],
    ["host", reverse.host],
    ...(showPublic
      ? ([["publicPort", String(reverse.public)]] as [string, string][])
      : []),
    ["controlPort", String(reverse.control)],
    ["transport", transportLabel(reverse.engine, reverse.transport)],
    ["protocol", t(reverse.protocol)],
    ...(showTarget
      ? ([
          ["localIP", reverse.local_ip],
          ["localPort", String(reverse.local_port)],
        ] as [string, string][])
      : []),
  ];

  return (
    <>
      <Dialog open onOpenChange={(open) => !open && !busy && requestClose()}>
        <DialogContent
          closeLabel={t("close")}
          scrollLayout="body"
          className="dialog-shell sm:max-w-3xl"
        >
          <DialogHeader>
            <DialogTitle>{t("reverseNewTitle")}</DialogTitle>
            <DialogDescription>{t("reverseFormHelp")}</DialogDescription>
            <div className="flex flex-wrap gap-1">
              {inventory.host.addresses.slice(0, 2).map((ip) => (
                <Address key={ip}>{ip}</Address>
              ))}
            </div>
          </DialogHeader>
          <DialogBody key={review ? "review" : "form"}>
            {error && (
              <Alert>
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}
            {review ? (
              <div className="flex flex-col gap-5">
                <div className="review-block">
                  <p className="mb-4 text-sm text-muted-foreground">
                    {t("reviewDesc")}
                  </p>
                  <dl className="review-grid">
                    {summary.map(([key, value]) => (
                      <div key={key} className="contents">
                        <dt>{t(key)}</dt>
                        <dd>
                          <bdi>{value}</bdi>
                        </dd>
                      </div>
                    ))}
                  </dl>
                </div>
                <PeerSettings draft={reverse} />
              </div>
            ) : (
              <form
                id="reverse-form"
                className="flex flex-col gap-4"
                onSubmit={(event) => {
                  event.preventDefault();
                  setReview(true);
                }}
              >
                <FormSection
                  icon={<Cpu />}
                  title={t("reverseEngine")}
                  description={t("reverseEngineDesc")}
                >
                  <EngineCards
                    value={reverse.engine}
                    installed={installed}
                    onChange={chooseEngine}
                    run={run}
                  />
                </FormSection>
                <FormSection
                  icon={<Gauge />}
                  title={t("reverseMode")}
                  description={t("reverseModeDesc")}
                >
                  <ModeCards
                    key={reverse.engine}
                    mode={reverse}
                    presets={enginePresets}
                    preset={preset}
                    onPreset={choosePreset}
                    onTransport={chooseTransport}
                    onProtocol={(value) => change("protocol", value)}
                    onMux={(value) => change("mux", value)}
                  />
                </FormSection>
                <FormSection
                  icon={<Server />}
                  title={t("reverseServer")}
                  description={t("reverseServerDesc")}
                >
                  <OptionCards
                    name="reverse-role"
                    label={t("role")}
                    value={reverse.role}
                    columns={2}
                    options={[
                      {
                        id: "entrance",
                        icon: <DoorOpen />,
                        title: t("entrance"),
                        help: t("reverseRoleEntranceHelp"),
                      },
                      {
                        id: "destination",
                        icon: <Server />,
                        title: t("destinationRole"),
                        help: t(
                          reverse.engine === "backhaul"
                            ? "reverseRoleDestinationBackhaul"
                            : "reverseRoleDestinationHelp",
                        ),
                      },
                    ]}
                    onChange={(value) => change("role", value)}
                  />
                  <FieldGroup columns>
                    <TextField
                      id="reverse-host"
                      label={t("host")}
                      help={t(
                        reverse.role === "entrance"
                          ? "reverseHostHere"
                          : "reverseHostThere",
                      )}
                      value={reverse.host}
                      onChange={(event) =>
                        change("host", event.target.value.trim())
                      }
                      dir="ltr"
                      required
                    />
                    <TextField
                      id="reverse-name"
                      label={t("name")}
                      optional
                      placeholder={`tunnel-${reverse.public}`}
                      value={reverse.name}
                      onChange={(event) => change("name", event.target.value)}
                      pattern="[a-zA-Z0-9_\-]{1,32}"
                      maxLength={32}
                    />
                    {showPublic && (
                      <div className="checked-field">
                        {" "}
                        <TextField
                          id="reverse-public"
                          label={t("publicPort")}
                          type="number"
                          inputMode="numeric"
                          min={1}
                          max={65535}
                          value={reverse.public}
                          onChange={(event) =>
                            change("public", Number(event.target.value))
                          }
                          required
                        />
                        <PortNote
                          single
                          engine={reverse.engine}
                          check={publicCheck}
                        />
                      </div>
                    )}
                    <div className="checked-field">
                      {" "}
                      <TextField
                        id="reverse-control"
                        label={t("controlPort")}
                        type="number"
                        inputMode="numeric"
                        min={1}
                        max={65535}
                        value={reverse.control}
                        onChange={(event) =>
                          change("control", Number(event.target.value))
                        }
                        required
                      />
                      {(reverse.public !== reverse.control || !showPublic) && (
                        <PortNote
                          single
                          engine={reverse.engine}
                          check={controlCheck}
                        />
                      )}
                    </div>
                  </FieldGroup>
                  <div className="token-row">
                    <TextField
                      id="reverse-token"
                      label={t("token")}
                      help={t("reverseTokenHelp")}
                      type="password"
                      dir="ltr"
                      value={reverse.token}
                      onChange={(event) =>
                        change("token", event.target.value.trim())
                      }
                      minLength={24}
                      maxLength={128}
                      pattern="[a-zA-Z0-9_\-]{24,128}"
                      required
                      autoComplete="new-password"
                    />
                    <div className="token-row-actions">
                      <Button
                        type="button"
                        variant="outline"
                        onClick={() => change("token", newToken())}
                      >
                        <KeyRound data-icon="inline-start" />
                        {t("generate")}
                      </Button>
                      {reverse.token && (
                        <CopyButton
                          variant="ghost"
                          text={reverse.token}
                          label={t("reverseCopyToken")}
                        />
                      )}
                    </div>
                  </div>
                  {noiseKey && (
                    <TextField
                      id="noise-public-key"
                      label={t("noiseKey")}
                      dir="ltr"
                      value={reverse.key}
                      onChange={(event) =>
                        change("key", event.target.value.trim())
                      }
                      required
                      maxLength={44}
                    />
                  )}
                </FormSection>
                {(showTarget || reverse.engine === "frp") && (
                  <FormSection
                    icon={<Target />}
                    title={t("reverseService")}
                    description={t(
                      !showTarget
                        ? "reverseFrpExtras"
                        : reverse.engine === "backhaul"
                          ? "backhaulTargetHelp"
                          : "reverseServiceDesc",
                    )}
                  >
                    <FieldGroup columns>
                      {showTarget && (
                        <>
                          <TextField
                            id="reverse-local-ip"
                            label={t("localIP")}
                            dir="ltr"
                            value={reverse.local_ip}
                            onChange={(event) =>
                              change("local_ip", event.target.value.trim())
                            }
                            required
                          />
                          <TextField
                            id="reverse-local-port"
                            label={t("localPort")}
                            type="number"
                            inputMode="numeric"
                            min={1}
                            max={65535}
                            value={reverse.local_port}
                            onChange={(event) =>
                              change("local_port", Number(event.target.value))
                            }
                            required
                          />
                        </>
                      )}
                      {reverse.engine === "frp" && (
                        <TextField
                          id="reverse-group"
                          label={t("group")}
                          value={reverse.group}
                          onChange={(event) =>
                            change("group", event.target.value)
                          }
                          required
                          pattern="[a-zA-Z0-9_\-]{1,32}"
                        />
                      )}
                      {reverse.engine === "frp" &&
                        reverse.transport === "wss" && (
                          <>
                            <TextField
                              id="reverse-cert"
                              label={t("certificate")}
                              dir="ltr"
                              value={reverse.certificate}
                              onChange={(event) =>
                                change("certificate", event.target.value)
                              }
                              required
                            />
                            <TextField
                              id="reverse-internal"
                              label={t("internalPort")}
                              type="number"
                              inputMode="numeric"
                              min={1}
                              max={65535}
                              value={reverse.internal}
                              onChange={(event) =>
                                change("internal", Number(event.target.value))
                              }
                              required
                            />
                          </>
                        )}
                    </FieldGroup>
                  </FormSection>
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
