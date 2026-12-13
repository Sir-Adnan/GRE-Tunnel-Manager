import { useMemo, useState } from "react";
import { Boxes, Clock, Network } from "lucide-react";
import { requestID } from "@/lib/request-id";
import { api } from "@/lib/api";
import { errorMessage, useT } from "@/lib/i18n";
import { engineName } from "@/lib/format";
import { FormSection } from "@/components/FormSection";
import { OptionCards } from "@/components/OptionCards";
import { TextField } from "@/components/shared";
import { Button } from "@/components/ui/button";
import { FieldGroup } from "@/components/ui/field";
import { Alert, AlertDescription } from "@/components/ui/alert";
import {
  freeHubIds,
  guessEntrance,
  hubExits,
  type HubExit,
} from "@/features/nodes/hub-model";
import { ServersSection } from "@/features/nodes/connect/ServersSection";
import { pairAddress } from "@/features/nodes/pair-address";
import type { Node } from "@/features/nodes/types";
import { LabMethodName } from "./LabMethod";
import {
  LAB_CANDIDATES,
  LAB_GROUPS,
  LAB_NODES_MAX,
  LAB_SETS,
  LAB_TRIAL_SECONDS,
  freeLabPort,
  labKnows,
  labReady,
  labSetOf,
  labTransport,
  labX86Only,
  type Lab,
  type LabSet,
} from "./lab-model";

const SET_IDS = Object.keys(LAB_SETS) as LabSet[];

/** The exits chosen at first: as many ready ones as a lab takes. */
const firstExits = (exits: HubExit[]) =>
  new Set(
    exits
      .filter(labReady)
      .slice(0, LAB_NODES_MAX)
      .map((e) => e.node.id),
  );

/** Which servers, which methods and where exits connect, then one button. */
export function LabSetup({
  nodes,
  onStarted,
  onCancel,
}: {
  nodes: Node[];
  onStarted: (lab: Lab) => void;
  /** Back to the last results, when there are any. */
  onCancel?: () => void;
}) {
  const t = useT();
  const [entranceID, setEntranceID] = useState(
    () => guessEntrance(nodes)?.id ?? "local",
  );
  const entrance = nodes.find((n) => n.id === entranceID);
  const exits = useMemo(() => hubExits(nodes, entrance), [nodes, entrance]);
  const [picked, setPicked] = useState(() => firstExits(exits));
  const [methods, setMethods] = useState(() => new Set(LAB_SETS.quick));
  const [address, setAddress] = useState(() =>
    pairAddress(entrance?.inventory?.host),
  );
  const [port, setPort] = useState(() => String(freeLabPort(entrance)));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const chosen = exits.filter((e) => picked.has(e.node.id) && labReady(e));
  const greID = methods.has("gre")
    ? freeHubIds([entrance, ...chosen.map((e) => e.node)], 1)[0]
    : 0;
  const trials = chosen.length * methods.size;
  const portNumber = Number(port);
  const validPort =
    Number.isInteger(portNumber) && portNumber >= 1 && portNumber <= 65535;
  const toggle = <T,>(set: Set<T>, value: T) => {
    const next = new Set(set);
    if (!next.delete(value)) next.add(value);
    return next;
  };

  function chooseEntrance(next: string) {
    const node = nodes.find((n) => n.id === next);
    setEntranceID(next);
    setPicked(firstExits(hubExits(nodes, node)));
    setAddress(pairAddress(node?.inventory?.host));
    setPort(String(freeLabPort(node)));
  }

  async function start() {
    if (!entrance) return;
    setBusy(true);
    setError("");
    try {
      onStarted(
        await api<Lab>("nodes/lab", {
          id: requestID(),
          entrance: {
            id: entrance.id,
            revision: entrance.local ? "" : entrance.revision,
            address: address.trim(),
          },
          destinations: chosen.map((e) => ({
            id: e.node.id,
            revision: e.node.local ? "" : e.node.revision,
            address: e.address,
          })),
          candidates: LAB_CANDIDATES.filter((c) => methods.has(c)),
          gre_id: greID,
          control_port: portNumber,
        }),
      );
    } catch (e) {
      setError(errorMessage(e));
      setBusy(false);
    }
  }

  return (
    <form
      className="lab-setup"
      onSubmit={(event) => {
        event.preventDefault();
        void start();
      }}
    >
      <ServersSection
        nodes={nodes}
        exits={exits}
        entrance={entranceID}
        chosen={new Set(chosen.map((e) => e.node.id))}
        max={LAB_NODES_MAX}
        reverse
        description={t("labServersDesc")}
        blocked={(node) => (labKnows(node) ? undefined : t("labExitOld"))}
        onEntrance={chooseEntrance}
        onChosen={setPicked}
      />
      <FormSection
        icon={<Boxes />}
        title={t("labMethods")}
        description={t("labMethodsDesc")}
      >
        <OptionCards
          name="lab-set"
          label={t("labMethods")}
          value={labSetOf(methods)}
          options={SET_IDS.map((id) => ({
            id,
            value: String(LAB_SETS[id].length),
            title: t(`labSet_${id}`),
            help: t(`labSet_${id}_help`),
          }))}
          onChange={(id) => setMethods(new Set(LAB_SETS[id]))}
        />
        <details className="advanced-block">
          <summary>
            {t("labPickMethods").replace("{n}", String(methods.size))}
          </summary>
          <div className="lab-groups">
            {LAB_GROUPS.map((group) => (
              <div
                key={group.kind}
                className="lab-group"
                role="group"
                aria-labelledby={`lab-group-${group.kind}`}
              >
                <span id={`lab-group-${group.kind}`} className="lab-group-name">
                  {group.kind === "base"
                    ? t("labGroup_base")
                    : engineName(group.kind)}
                </span>
                <div className="lab-chips">
                  {group.candidates.map((candidate) => (
                    <button
                      key={candidate}
                      type="button"
                      className="lab-chip"
                      aria-pressed={methods.has(candidate)}
                      onClick={() => setMethods((s) => toggle(s, candidate))}
                    >
                      {labTransport(candidate) || (
                        <LabMethodName candidate={candidate} />
                      )}
                      {labX86Only(candidate) && <small>{t("labX86")}</small>}
                    </button>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </details>
      </FormSection>
      <FormSection
        icon={<Network />}
        title={t("labConnection")}
        description={t("labConnectionDesc")}
      >
        <FieldGroup columns>
          <TextField
            id="lab-address"
            label={t("connectAddress")}
            dir="ltr"
            value={address}
            required
            onChange={(e) => setAddress(e.target.value)}
          />
          <TextField
            id="lab-port"
            label={t("labControlPort")}
            dir="ltr"
            type="number"
            min={1}
            max={65535}
            value={port}
            required
            onChange={(e) => setPort(e.target.value)}
          />
        </FieldGroup>
      </FormSection>
      <p className="lab-safe">{t("labSafe")}</p>
      {(error || greID === undefined) && (
        <Alert variant="destructive" role="alert">
          <AlertDescription>{error || t("labNoGRE")}</AlertDescription>
        </Alert>
      )}
      <div className="lab-start">
        <span className="lab-start-time">
          <Clock aria-hidden />
          {t("labTime").replace(
            "{n}",
            String(Math.max(1, Math.round((trials * LAB_TRIAL_SECONDS) / 60))),
          )}
        </span>
        {onCancel && (
          <Button
            type="button"
            variant="outline"
            disabled={busy}
            onClick={onCancel}
          >
            {t("cancel")}
          </Button>
        )}
        <Button
          type="submit"
          disabled={
            busy ||
            !trials ||
            !entrance ||
            !labKnows(entrance) ||
            greID === undefined ||
            !validPort ||
            !address.trim()
          }
        >
          {t("labStart").replace("{n}", String(trials))}
        </Button>
      </div>
    </form>
  );
}
