import { useContext, useMemo, useState } from "react";
import { Cable, Gauge, Network, Sparkles } from "lucide-react";
import { api, type Preset } from "@/lib/api";
import { LocaleContext, errorMessage, useT } from "@/lib/i18n";
import { engineName } from "@/lib/format";
import { requestID } from "@/lib/request-id";
import { FormSection } from "@/components/FormSection";
import { TextField } from "@/components/shared";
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
import { DEFAULT_MTU } from "@/features/gre/mtu";
import { MtuPicker } from "@/features/gre/MtuPicker";
import { targetOn } from "@/features/reverse/engines";
import { PairMethodCards, PairModeCards } from "../PairMethod";
import { REVERSE_PAIR_VERSION, type PairKind } from "../pair-model";
import { pairAddress } from "../pair-address";
import { usePairMode, type PairStart } from "../use-pair-mode";
import {
  BATCH_EXITS_MAX,
  guessEntrance,
  hubExits,
  linked,
  type HubExit,
} from "../hub-model";
import type { Node } from "../types";
import {
  connectLines,
  connectMtuLimit,
  connectProblem,
  connectRequest,
  defaultPorts,
  installsOn,
  takenPort,
  type ConnectPlan,
} from "./connect-model";
import { ConnectLines } from "./ConnectLines";
import { ServersSection } from "./ServersSection";

/** The exits proposed first: those asked for, else every free one. */
function proposed(exits: HubExit[], asked?: string[]) {
  const ready = exits.filter((e) => e.operable);
  const wanted = asked?.length
    ? ready.filter((e) => asked.includes(e.node.id))
    : ready.filter((e) => !linked(e) && e.state === "none");
  return new Set(
    (wanted.length ? wanted : ready.slice(0, 1))
      .slice(0, BATCH_EXITS_MAX)
      .map((e) => e.node.id),
  );
}

/**
 * Tunnels between servers of this panel, both ends in one go: who is the
 * entrance, which exits, which method. GRE and the reverse engines share the
 * form; a reverse exit dials the entrance, whichever of the two has the panel.
 */
export function ConnectDialog({
  nodes,
  kinds,
  entrance: askedEntrance,
  exits: askedExits,
  start,
  onStarted,
  onClose,
}: {
  nodes: Node[];
  /** The methods offered; all of them by default. */
  kinds?: PairKind[];
  entrance?: string;
  exits?: string[];
  /** A method chosen elsewhere: the guide or the Tunnel Lab. */
  start?: PairStart;
  onStarted: (count: number) => void;
  onClose: () => void;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const [id] = useState(requestID);
  const [entranceID, setEntranceID] = useState(
    () => askedEntrance ?? guessEntrance(nodes)?.id ?? "",
  );
  const entrance = nodes.find((n) => n.id === entranceID);
  const exits = useMemo(() => hubExits(nodes, entrance), [nodes, entrance]);
  const [chosen, setChosen] = useState(() => proposed(exits, askedExits));
  const picked = exits.filter((e) => e.operable && chosen.has(e.node.id));
  const presets = (nodes.find((n) => n.local)?.inventory?.presets ??
    []) as Preset[];
  const { mode, setMode, chooseKind } = usePairMode(presets, {
    ...start,
    kind: start?.kind ?? kinds?.[0],
  });
  const reverse = mode.kind !== "gre";
  const [address, setAddress] = useState(() =>
    pairAddress(entrance?.inventory?.host),
  );
  const [mtu, setMtu] = useState(DEFAULT_MTU);
  const [name, setName] = useState("");
  // Ports follow the entrance's free ones until they are typed.
  const [typed, setTyped] = useState<{ public?: string; control?: string }>(
    () => (start?.controlPort ? { control: String(start.controlPort) } : {}),
  );
  const free = defaultPorts(entrance, picked.length);
  const ports = {
    public: typed.public ?? String(free.public),
    control: typed.control ?? String(free.control),
  };
  const [service, setService] = useState({ ip: "127.0.0.1", port: "443" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const plan: ConnectPlan = {
    kind: mode.kind,
    transport: mode.transport,
    protocol: mode.protocol,
    address,
    mtu,
    control: Number(ports.control),
    public: Number(ports.public),
    localIP: service.ip,
    localPort: Number(service.port),
    name,
  };
  const list = (items: Node[]) =>
    new Intl.ListFormat(locale).format(items.map((n) => n.name));
  const problem = connectProblem(plan, entrance, picked);
  const lines = connectLines(plan, entrance, picked) ?? [];
  const taken = takenPort(plan, entrance, picked.length);
  const installs = installsOn(plan, entrance, picked);
  const servers = [entrance, ...picked.map((e) => e.node)];
  const problemText = !problem
    ? ""
    : problem.code === "outdated"
      ? t("pairAgentOutdated")
          .replace("{version}", REVERSE_PAIR_VERSION)
          .replace("{servers}", list(problem.servers))
      : problem.code === "mtu"
        ? t("greMtuRange").replace("{max}", String(problem.max))
        : problem.code === "many"
          ? t("connectMany").replace("{n}", String(BATCH_EXITS_MAX))
          : t(`connectProblem_${problem.code}`);

  function chooseEntrance(next: string) {
    const node = nodes.find((n) => n.id === next);
    setEntranceID(next);
    setAddress(pairAddress(node?.inventory?.host));
    // The old entrance usually becomes the exit, as a swap would do.
    const others = hubExits(nodes, node);
    const kept = others.filter((e) => e.operable && chosen.has(e.node.id));
    setChosen(
      kept.length
        ? new Set(kept.map((e) => e.node.id))
        : proposed(others, [entranceID]),
    );
    setError("");
  }
  async function connect() {
    if (!entrance) return;
    setBusy(true);
    setError("");
    try {
      await api("nodes/batch", connectRequest(id, plan, entrance, picked));
      onStarted(picked.length);
    } catch (e) {
      setError(errorMessage(e));
      setBusy(false);
    }
  }
  const portField = (key: "public" | "control") => (
    <TextField
      id={`connect-${key}`}
      label={t(
        picked.length > 1
          ? key === "public"
            ? "hubFirstPublicPort"
            : "hubFirstControlPort"
          : key === "public"
            ? "pairPublicPort"
            : "pairControlPort",
      )}
      type="number"
      inputMode="numeric"
      dir="ltr"
      min={1}
      max={65535}
      value={ports[key]}
      error={
        taken !== undefined && Number(ports[key]) === taken
          ? t("connectPortTaken")
          : undefined
      }
      onChange={(e) => setTyped((p) => ({ ...p, [key]: e.target.value }))}
      required
    />
  );

  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent closeLabel={t("close")} className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>{t("connectTitle")}</DialogTitle>
          <DialogDescription>{t("connectHelp")}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          {error && (
            <Alert variant="destructive" role="alert">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          <form
            id="connect-form"
            className="flex flex-col gap-4"
            onSubmit={(event) => {
              event.preventDefault();
              if (!problem) void connect();
            }}
          >
            <ServersSection
              nodes={nodes}
              exits={exits}
              entrance={entranceID}
              chosen={new Set(picked.map((e) => e.node.id))}
              max={BATCH_EXITS_MAX}
              reverse={reverse}
              description={t(
                reverse ? "connectServersReverse" : "connectServersGRE",
              )}
              onEntrance={chooseEntrance}
              onChosen={setChosen}
            />
            {kinds?.length !== 1 && (
              <FormSection
                icon={<Sparkles />}
                title={t("pairMethod")}
                description={t(
                  kinds && !kinds.includes("gre")
                    ? "reverseEngineDesc"
                    : "pairMethodDesc",
                )}
              >
                <PairMethodCards
                  name="connect-kind"
                  value={mode.kind}
                  kinds={kinds}
                  servers={servers}
                  onChange={(kind) => {
                    setError("");
                    chooseKind(kind);
                  }}
                />
              </FormSection>
            )}
            {reverse && (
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
            )}
            <FormSection
              icon={reverse ? <Network /> : <Cable />}
              title={t(reverse ? "pairPortsService" : "pairTunnel")}
              description={t(
                !reverse
                  ? "pairTunnelDesc"
                  : picked.length > 1
                    ? "hubPortsDesc"
                    : targetOn(mode.engine) === "entrance"
                      ? "pairServiceOnEntrance"
                      : "pairServiceDesc",
              )}
            >
              <FieldGroup columns>
                {/* Alone on its row when no name field stands beside it. */}
                <div className={picked.length === 1 ? "" : "sm:col-span-2"}>
                  <TextField
                    id="connect-address"
                    label={t("connectAddress")}
                    help={t("pairAddressHelp")}
                    dir="ltr"
                    value={address}
                    required
                    onChange={(e) => setAddress(e.target.value)}
                  />
                </div>
                {picked.length === 1 && (
                  <TextField
                    id="connect-name"
                    label={t("name")}
                    optional
                    placeholder={picked[0].node.name}
                    value={name}
                    maxLength={64}
                    onChange={(e) => setName(e.target.value)}
                  />
                )}
                {reverse ? (
                  <>
                    {portField("public")}
                    {portField("control")}
                    <TextField
                      id="connect-service-ip"
                      label={t("pairServiceIP")}
                      dir="ltr"
                      value={service.ip}
                      required
                      onChange={(e) =>
                        setService((s) => ({ ...s, ip: e.target.value }))
                      }
                    />
                    <TextField
                      id="connect-service-port"
                      label={t("pairServicePort")}
                      type="number"
                      inputMode="numeric"
                      dir="ltr"
                      min={1}
                      max={65535}
                      value={service.port}
                      required
                      onChange={(e) =>
                        setService((s) => ({ ...s, port: e.target.value }))
                      }
                    />
                  </>
                ) : (
                  <MtuPicker
                    id="connect-mtu"
                    className="sm:col-span-2"
                    value={mtu}
                    max={connectMtuLimit(address, picked)}
                    onChange={setMtu}
                  />
                )}
              </FieldGroup>
            </FormSection>
            {lines.length > 0 && !problem && (
              <ConnectLines plan={plan} lines={lines} />
            )}
            {reverse && installs.length > 0 && !problem && (
              <Alert>
                <AlertDescription>
                  {t("pairInstallNote")
                    .replace("{engine}", engineName(mode.kind))
                    .replace("{servers}", list(installs))}
                </AlertDescription>
              </Alert>
            )}
          </form>
        </DialogBody>
        <DialogFooter layout="summary">
          <p className="min-w-0 flex-1 text-xs leading-5 text-muted-foreground">
            {problemText || t("connectSafe")}
          </p>
          <div className="flex shrink-0 gap-2">
            <Button variant="outline" disabled={busy} onClick={onClose}>
              {t("cancel")}
            </Button>
            <Button
              type="submit"
              form="connect-form"
              disabled={busy || !!problem}
            >
              <Network data-icon="inline-start" />
              {busy
                ? t("working")
                : picked.length > 1
                  ? t("hubConnectAll").replace("{n}", String(picked.length))
                  : t("connectOne")}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
