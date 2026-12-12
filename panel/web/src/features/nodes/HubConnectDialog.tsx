import { useContext, useMemo, useState } from "react";
import { Cable, Gauge, Network, Sparkles } from "lucide-react";
import { api, type Preset } from "@/lib/api";
import { LocaleContext, errorMessage, useT } from "@/lib/i18n";
import { engineName } from "@/lib/format";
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
import { normalTransport, transportLabel } from "@/features/reverse/engines";
import { pairAddress } from "./pair-address";
import { freeHubIds, hubExitPorts, type HubExit } from "./hub-model";
import { REVERSE_PAIR_VERSION, missingOn, outdatedFor } from "./pair-model";
import { PairMethodCards, PairModeCards } from "./PairMethod";
import { usePairMode, type PairStart } from "./use-pair-mode";
import { DEFAULT_MTU } from "@/features/gre/mtu";
import { MtuPicker } from "@/features/gre/MtuPicker";
import type { Node } from "./types";

function requestID() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
}

/**
 * Connects the chosen exits to this server: one paired tunnel each, GRE or a
 * reverse engine. Reverse tunnels take consecutive control and public ports
 * on this server, one pair per exit, and share the service address.
 */
export function HubConnectDialog({
  nodes,
  exits,
  start,
  onStarted,
  onClose,
}: {
  nodes: Node[];
  exits: HubExit[];
  /** A method chosen elsewhere, such as the Tunnel Lab's recommendation. */
  start?: PairStart;
  onStarted: (count: number) => void;
  onClose: () => void;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const local = nodes.find((n) => n.local);
  const presets = (local?.inventory?.presets ?? []) as Preset[];
  const [id] = useState(requestID);
  const [bind, setBind] = useState(() => pairAddress(local?.inventory?.host));
  const [mtu, setMtu] = useState(DEFAULT_MTU);
  const { mode, setMode, chooseKind } = usePairMode(presets, start);
  const [ports, setPorts] = useState({
    control: String(start?.controlPort ?? 7000),
    public: "443",
    localIP: "127.0.0.1",
    localPort: "443",
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const reverse = mode.kind !== "gre";
  const servers = [local, ...exits.map((e) => e.node)];
  const outdated = outdatedFor(mode.kind, servers);
  const missing = missingOn(mode.kind, servers);
  const list = (items: Node[]) =>
    new Intl.ListFormat(locale).format(items.map((n) => n.name));
  const ids = useMemo(
    () =>
      freeHubIds(
        nodes,
        exits.map((e) => e.node),
        exits.length,
      ),
    [nodes, exits],
  );
  const assigned = hubExitPorts(
    Number(ports.control),
    Number(ports.public),
    exits.length,
  );
  const ipv6 = bind.includes(":") || exits.some((e) => e.address.includes(":"));
  const limit = ipv6 ? 1452 : 1472;
  const problem = reverse
    ? outdated.length
      ? t("pairAgentOutdated")
          .replace("{version}", REVERSE_PAIR_VERSION)
          .replace("{servers}", list(outdated))
      : !assigned
        ? t("hubPortsOverlap")
        : ""
    : ids.length < exits.length
      ? t("hubNoFreeIds")
      : mtu < 1280 || mtu > limit
        ? t("greMtuRange").replace("{max}", String(limit))
        : "";

  async function connect() {
    setBusy(true);
    setError("");
    const entrance = { id: "local", revision: "", address: bind.trim() };
    const node = (exit: HubExit) => ({
      id: exit.node.id,
      revision: exit.node.revision,
      address: reverse ? "" : exit.address,
    });
    try {
      await api(
        "nodes/batch",
        reverse
          ? {
              id,
              entrance,
              kind: mode.kind,
              transport: normalTransport(mode.kind, mode.transport),
              protocol: mode.protocol,
              local_ip: ports.localIP.trim(),
              local_port: Number(ports.localPort),
              exits: exits.map((exit, i) => ({
                node: node(exit),
                gre_id: 0,
                name: exit.node.name.slice(0, 64),
                control_port: assigned![i].control,
                public_port: assigned![i].public,
              })),
            }
          : {
              id,
              entrance,
              mtu,
              exits: exits.map((exit, i) => ({
                node: node(exit),
                gre_id: ids[i],
                name: exit.node.name.slice(0, 64),
              })),
            },
      );
      onStarted(exits.length);
    } catch (e) {
      setError(errorMessage(e));
      setBusy(false);
    }
  }
  const port = (key: keyof typeof ports, label: string, help?: string) => (
    <TextField
      id={`hub-${key}`}
      label={label}
      help={help}
      value={ports[key]}
      type={key === "localIP" ? "text" : "number"}
      dir="ltr"
      onChange={(e) => setPorts((p) => ({ ...p, [key]: e.target.value }))}
    />
  );

  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent
        closeLabel={t("close")}
        scrollLayout="body"
        className="dialog-shell sm:max-w-3xl"
      >
        <DialogHeader>
          <DialogTitle>{t("hubConnectTitle")}</DialogTitle>
          <DialogDescription>{t("hubConnectHelp")}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="flex flex-col gap-4">
            {(error || problem) && (
              <Alert variant="destructive">
                <AlertDescription>{error || problem}</AlertDescription>
              </Alert>
            )}
            <FormSection
              icon={<Sparkles />}
              title={t("pairMethod")}
              description={t("pairMethodDesc")}
            >
              <PairMethodCards
                name="hub-kind"
                value={mode.kind}
                servers={servers}
                onChange={(kind) => {
                  setError("");
                  chooseKind(kind);
                }}
              />
            </FormSection>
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
              description={t(reverse ? "hubPortsDesc" : "pairTunnelDesc")}
            >
              <FieldGroup columns={reverse}>
                <TextField
                  id="hub-bind"
                  label={t("greLocalIP")}
                  dir="ltr"
                  value={bind}
                  onChange={(e) => setBind(e.target.value)}
                />
                {reverse ? (
                  <>
                    {port("public", t("hubFirstPublicPort"))}
                    {port("control", t("hubFirstControlPort"))}
                    {port("localIP", t("pairServiceIP"))}
                    {port("localPort", t("pairServicePort"))}
                  </>
                ) : (
                  <MtuPicker
                    id="hub-mtu"
                    value={mtu}
                    max={limit}
                    onChange={setMtu}
                  />
                )}
              </FieldGroup>
            </FormSection>
            <div className="flex flex-col gap-2">
              <span className="text-sm font-medium">{t("hubConnectList")}</span>
              <ul className="gre-bulk-list">
                {exits.map((exit, i) => (
                  <li key={exit.node.id}>
                    <span className="min-w-0 truncate">
                      <bdi>{exit.node.name}</bdi>
                    </span>
                    <bdi
                      dir="ltr"
                      className="shrink-0 font-mono text-xs text-muted-foreground"
                    >
                      {reverse
                        ? `${engineName(mode.kind)} ${transportLabel(mode.kind, mode.transport)} · :${assigned?.[i].public ?? "—"} ⇄ :${assigned?.[i].control ?? "—"}`
                        : `GRE ${ids[i] ?? "—"} · ${bind} → ${exit.address}`}
                    </bdi>
                  </li>
                ))}
              </ul>
            </div>
            {reverse && missing.length > 0 && (
              <Alert>
                <AlertDescription>
                  {t("pairInstallNote")
                    .replace("{engine}", engineName(mode.kind))
                    .replace("{servers}", list(missing))}
                </AlertDescription>
              </Alert>
            )}
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={onClose}>
            {t("cancel")}
          </Button>
          <Button
            disabled={busy || !!problem || !bind.trim()}
            onClick={() => void connect()}
          >
            {t("hubConnectAll").replace("{n}", String(exits.length))}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
