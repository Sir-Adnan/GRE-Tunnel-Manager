import { useState } from "react";
import { Boxes, Clock, Network, Server } from "lucide-react";
import { api } from "@/lib/api";
import { errorMessage, useT } from "@/lib/i18n";
import { engineName } from "@/lib/format";
import { FormSection } from "@/components/FormSection";
import { OptionCards } from "@/components/OptionCards";
import { TextField } from "@/components/shared";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { FieldGroup } from "@/components/ui/field";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { freeHubIds, type HubExit } from "@/features/nodes/hub-model";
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
  labReady,
  labSetOf,
  labTransport,
  labX86Only,
  type Lab,
  type LabSet,
} from "./lab-model";

const SET_IDS = Object.keys(LAB_SETS) as LabSet[];

function requestID() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
}

/** Which exits, which methods and where they connect, then one button. */
export function LabSetup({
  nodes,
  exits,
  onStarted,
  onCancel,
}: {
  nodes: Node[];
  exits: HubExit[];
  onStarted: (lab: Lab) => void;
  /** Back to the last results, when there are any. */
  onCancel?: () => void;
}) {
  const t = useT();
  const local = nodes.find((n) => n.local);
  const [picked, setPicked] = useState(
    () =>
      new Set(
        exits
          .filter(labReady)
          .slice(0, LAB_NODES_MAX)
          .map((e) => e.node.id),
      ),
  );
  const [methods, setMethods] = useState(() => new Set(LAB_SETS.quick));
  const [address, setAddress] = useState(() =>
    pairAddress(local?.inventory?.host),
  );
  const [port, setPort] = useState(() =>
    String(freeLabPort(local?.inventory?.resources ?? [])),
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const chosen = exits.filter((e) => picked.has(e.node.id) && labReady(e));
  const greID = methods.has("gre")
    ? freeHubIds(
        nodes,
        chosen.map((e) => e.node),
        1,
      )[0]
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

  async function start() {
    setBusy(true);
    setError("");
    try {
      onStarted(
        await api<Lab>("nodes/lab", {
          id: requestID(),
          entrance: { id: "local", revision: "", address: address.trim() },
          destinations: chosen.map((e) => ({
            id: e.node.id,
            revision: e.node.revision,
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
      <FormSection
        icon={<Server />}
        title={t("labExits")}
        description={t("labExitsDesc")}
      >
        <div className="lab-exit-picks">
          {exits.map((exit) => {
            const ready = labReady(exit);
            const on = ready && picked.has(exit.node.id);
            const off = !ready || (!on && chosen.length >= LAB_NODES_MAX);
            return (
              <label
                key={exit.node.id}
                className="lab-exit-pick"
                data-checked={on || undefined}
                data-disabled={off || undefined}
              >
                <Checkbox
                  checked={on}
                  disabled={off}
                  onCheckedChange={() =>
                    setPicked((s) => toggle(s, exit.node.id))
                  }
                />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-sm font-medium">
                    <bdi>{exit.node.name}</bdi>
                  </span>
                  <span className="block truncate text-xs text-muted-foreground">
                    {ready ? (
                      <bdi dir="ltr" className="font-mono">
                        {exit.address}
                      </bdi>
                    ) : (
                      t(
                        exit.node.status !== "online"
                          ? "labExitOffline"
                          : exit.operable
                            ? "labExitOld"
                            : "labExitNoOps",
                      )
                    )}
                  </span>
                </span>
              </label>
            );
          })}
        </div>
      </FormSection>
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
            label={t("labAddress")}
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
