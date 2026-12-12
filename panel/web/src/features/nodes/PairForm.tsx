import { useContext, useMemo, useState } from "react";
import {
  ArrowLeftRight,
  Cable,
  Gauge,
  Network,
  Server,
  Sparkles,
} from "lucide-react";
import { api } from "@/lib/api";
import { LocaleContext, errorMessage, useT } from "@/lib/i18n";
import { engineName } from "@/lib/format";
import { FormSection } from "@/components/FormSection";
import { TextField } from "@/components/shared";
import { Button } from "@/components/ui/button";
import { Alert, AlertDescription } from "@/components/ui/alert";
import {
  Dialog,
  DialogContent,
  DialogBody,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogDescription,
} from "@/components/ui/dialog";
import { FieldGroup } from "@/components/ui/field";
import { maxMtu } from "@/features/gre/model";
import { DEFAULT_MTU } from "@/features/gre/mtu";
import { MtuPicker } from "@/features/gre/MtuPicker";
import { targetOn, transportLabel } from "@/features/reverse/engines";
import { ENGINE_ICONS } from "@/features/reverse/icons";
import { NodeTopology } from "./NodeTopology";
import { pairAddress } from "./pair-address";
import {
  REVERSE_PAIR_VERSION,
  missingOn,
  outdatedFor,
  pairRequest,
  type PairKind,
} from "./pair-model";
import { PairMethodCards, PairModeCards } from "./PairMethod";
import { usePairMode, type PairStart } from "./use-pair-mode";
import type { Preset } from "@/lib/api";
import type { Node } from "./types";

const eligible = (n: Node) =>
  n.status === "online" && n.capabilities.includes("connections.pair.v1");
function requestID() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
}
const address = (n?: Node) => pairAddress(n?.inventory?.host);

/**
 * One tunnel on two servers at once: the method (GRE or a reverse engine),
 * the two servers, how they talk and, for reverse tunnels, the ports and the
 * service. The hub makes every secret and installs a missing engine, so
 * nothing has to be copied between the servers.
 */
export function PairForm({
  nodes,
  start,
  onCreated,
  onClose,
}: {
  nodes: Node[];
  start?: PairStart;
  onCreated: () => void;
  onClose: () => void;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const list = (items: Node[]) =>
    new Intl.ListFormat(locale).format(items.map((n) => n.name));
  const ready = nodes.filter(eligible);
  const presets: Preset[] = useMemo(
    () =>
      (nodes.find((n) => n.local)?.inventory?.presets ??
        nodes.find((n) => n.inventory?.presets)?.inventory?.presets ??
        []) as Preset[],
    [nodes],
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [review, setReview] = useState(false);
  const [id] = useState(requestID);
  const [name, setName] = useState("");
  // The Tunnel Lab measured from this server to one exit; start from that pair.
  const asked = ready.find((n) => !n.local && n.id === start?.destination);
  const first = (asked && ready.find((n) => n.local)) || ready[0];
  const second = asked ?? ready[1];
  const [entrance, setEntrance] = useState(first?.id || "");
  const [destination, setDestination] = useState(second?.id || "");
  const [entranceIP, setEntranceIP] = useState(address(first));
  const [destinationIP, setDestinationIP] = useState(address(second));
  const [greID, setGREID] = useState("1");
  const [mtu, setMTU] = useState(DEFAULT_MTU);
  const [ports, setPorts] = useState({
    control: String(start?.controlPort ?? 7000),
    public: "443",
    localIP: "127.0.0.1",
    localPort: "443",
  });
  const { mode, setMode, chooseKind: pickKind } = usePairMode(presets, start);
  const node = (value: string) => nodes.find((n) => n.id === value);
  const servers = [node(entrance), node(destination)];
  const reverse = mode.kind !== "gre";
  const outdated = outdatedFor(mode.kind, servers);
  const missing = missingOn(mode.kind, servers);
  const targetHere = targetOn(mode.engine) === "entrance";

  function chooseKind(kind: PairKind) {
    setError("");
    pickKind(kind);
  }
  const choose = (value: string, side: "entrance" | "destination") => {
    if (side === "entrance") {
      setEntrance(value);
      setEntranceIP(address(node(value)));
    } else {
      setDestination(value);
      setDestinationIP(address(node(value)));
    }
  };
  const draft = () =>
    pairRequest({
      id,
      name,
      kind: mode.kind,
      entrance: {
        id: entrance,
        revision: node(entrance)?.revision || "",
        address: entranceIP,
      },
      destination: {
        id: destination,
        revision: node(destination)?.revision || "",
        address: destinationIP,
      },
      greID: Number(greID),
      mtu,
      transport: mode.transport,
      protocol: mode.protocol,
      controlPort: Number(ports.control),
      publicPort: Number(ports.public),
      localIP: ports.localIP,
      localPort: Number(ports.localPort),
    });
  async function submit() {
    setBusy(true);
    setError("");
    try {
      await api("nodes/pairs", draft());
      onCreated();
    } catch (e) {
      setError(errorMessage(e));
      setReview(false);
    } finally {
      setBusy(false);
    }
  }
  const nameOf = (value: string) => node(value)?.name || value;
  const port = (key: keyof typeof ports, label: string, help?: string) => (
    <TextField
      id={`pair-${key}`}
      label={label}
      help={help}
      value={ports[key]}
      type="number"
      min={1}
      max={65535}
      onChange={(e) => setPorts((p) => ({ ...p, [key]: e.target.value }))}
      required
    />
  );
  const summary: [string, string][] = reverse
    ? [
        ["method", engineName(mode.kind)],
        ["transport", transportLabel(mode.kind, mode.transport)],
        ["protocol", t(mode.protocol)],
        ["publicPort", `${entranceIP}:${ports.public}`],
        ["controlPort", ports.control],
        ["pairServiceIP", `${ports.localIP}:${ports.localPort}`],
      ]
    : [
        ["method", "GRE"],
        ["tunnelId", greID],
        ["MTU", String(mtu)],
      ];

  return (
    <Dialog open onOpenChange={(value) => !busy && !value && onClose()}>
      <DialogContent
        scrollLayout="body"
        className="dialog-shell sm:max-w-3xl"
        closeLabel={t("close")}
      >
        <DialogHeader>
          <DialogTitle>{t(review ? "pairReview" : "pairCreate")}</DialogTitle>
          <DialogDescription>
            {t(review ? "pairReviewHelp" : "pairFormHelp")}
          </DialogDescription>
        </DialogHeader>
        <DialogBody key={review ? "review" : "form"}>
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          {review ? (
            <div className="flex flex-col gap-5">
              <div className="pair-review-route" dir="ltr">
                {[
                  [entrance, entranceIP, "pairEntrance"],
                  [
                    destination,
                    reverse ? "" : destinationIP,
                    "pairDestination",
                  ],
                ].map(([n, ip, role], i) => (
                  <div key={role} className="contents">
                    {i === 1 && (
                      <span className="pair-review-wire" aria-hidden>
                        {reverse ? (
                          ENGINE_ICONS[mode.engine as keyof typeof ENGINE_ICONS]
                        ) : (
                          <Cable />
                        )}
                      </span>
                    )}
                    <div
                      className="pair-review-end"
                      dir={locale === "fa" ? "rtl" : "ltr"}
                    >
                      <span className="text-xs text-muted-foreground">
                        {t(role)}
                      </span>
                      <bdi className="font-medium [overflow-wrap:anywhere]">
                        {nameOf(n)}
                      </bdi>
                      {ip && (
                        <bdi dir="ltr" className="ltr-value font-mono text-xs">
                          {ip}
                        </bdi>
                      )}
                    </div>
                  </div>
                ))}
              </div>
              <div className="review-block">
                <dl className="review-grid">
                  <div className="contents">
                    <dt>{t("name")}</dt>
                    <dd>
                      <bdi>{name.trim() || t("pairAutoName")}</bdi>
                    </dd>
                  </div>
                  {summary.map(([key, value]) => (
                    <div key={key} className="contents">
                      <dt>{key === "MTU" ? "MTU" : t(key)}</dt>
                      <dd>
                        <bdi dir="ltr">{value}</bdi>
                      </dd>
                    </div>
                  ))}
                </dl>
              </div>
              <Alert>
                <AlertDescription>
                  {t(reverse ? "pairReverseHelp" : "pairGREHelp")}
                  {missing.length > 0 && (
                    <>
                      {" "}
                      {t("pairInstallNote")
                        .replace("{engine}", engineName(mode.kind))
                        .replace("{servers}", list(missing))}
                    </>
                  )}
                </AlertDescription>
              </Alert>
            </div>
          ) : (
            <form
              id="pair-form"
              className="flex flex-col gap-4"
              onSubmit={(event) => {
                event.preventDefault();
                setReview(true);
              }}
            >
              <FormSection
                icon={<Sparkles />}
                title={t("pairMethod")}
                description={t("pairMethodDesc")}
              >
                <PairMethodCards
                  name="pair-kind"
                  value={mode.kind}
                  servers={servers}
                  onChange={chooseKind}
                />
              </FormSection>
              <FormSection
                icon={<Server />}
                title={t("pairServers")}
                description={t(
                  reverse ? "pairServersReverseDesc" : "pairServersGREDesc",
                )}
              >
                <NodeTopology
                  choices={ready.map((n) => ({ value: n.id, label: n.name }))}
                  entrance={entrance}
                  destination={destination}
                  entranceIP={entranceIP}
                  destinationIP={destinationIP}
                  gre={!reverse}
                  onChoose={choose}
                  onAddress={(v, side) =>
                    side === "entrance" ? setEntranceIP(v) : setDestinationIP(v)
                  }
                  onSwap={() => {
                    setEntrance(destination);
                    setDestination(entrance);
                    setEntranceIP(destinationIP);
                    setDestinationIP(entranceIP);
                  }}
                />
                {outdated.length > 0 && (
                  <Alert variant="destructive">
                    <AlertDescription>
                      {t("pairAgentOutdated")
                        .replace("{version}", REVERSE_PAIR_VERSION)
                        .replace("{servers}", list(outdated))}
                    </AlertDescription>
                  </Alert>
                )}
              </FormSection>
              {reverse ? (
                <>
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
                  <FormSection
                    icon={<Network />}
                    title={t("pairPortsService")}
                    description={t(
                      targetHere ? "pairServiceOnEntrance" : "pairServiceDesc",
                    )}
                  >
                    <FieldGroup columns>
                      {port("public", t("pairPublicPort"))}
                      {port("control", t("pairControlPort"))}
                      <TextField
                        id="pair-local-ip"
                        label={t("pairServiceIP")}
                        value={ports.localIP}
                        dir="ltr"
                        onChange={(e) =>
                          setPorts((p) => ({ ...p, localIP: e.target.value }))
                        }
                        required
                      />
                      {port("localPort", t("pairServicePort"))}
                    </FieldGroup>
                  </FormSection>
                </>
              ) : (
                <FormSection
                  icon={<Cable />}
                  title={t("pairTunnel")}
                  description={t("pairTunnelDesc")}
                >
                  <FieldGroup>
                    <TextField
                      id="pair-gre-id"
                      label={t("tunnelId")}
                      value={greID}
                      type="number"
                      min={1}
                      max={250}
                      onChange={(e) => setGREID(e.target.value)}
                      required
                    />
                    <MtuPicker
                      id="pair-mtu"
                      value={mtu}
                      max={Math.min(maxMtu(entranceIP), maxMtu(destinationIP))}
                      onChange={setMTU}
                    />
                  </FieldGroup>
                </FormSection>
              )}
              <TextField
                id="pair-name"
                label={t("name")}
                help={t("pairNameHelp")}
                value={name}
                onChange={(e) => setName(e.target.value)}
                maxLength={64}
              />
            </form>
          )}
        </DialogBody>
        <DialogFooter>
          {review ? (
            <>
              <Button
                type="button"
                variant="outline"
                disabled={busy}
                onClick={() => setReview(false)}
              >
                {t("back")}
              </Button>
              <Button disabled={busy} onClick={() => void submit()}>
                <ArrowLeftRight data-icon="inline-start" />
                {busy ? t("working") : t("pairStart")}
              </Button>
            </>
          ) : (
            <>
              <Button type="button" variant="outline" onClick={onClose}>
                {t("cancel")}
              </Button>
              <Button
                type="submit"
                form="pair-form"
                disabled={
                  !entrance ||
                  !destination ||
                  entrance === destination ||
                  outdated.length > 0
                }
              >
                {t("pairReview")}
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
