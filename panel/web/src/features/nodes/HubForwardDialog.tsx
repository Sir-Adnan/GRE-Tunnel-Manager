import { useState } from "react";
import { operate } from "@/lib/api";
import { errorMessage, useT } from "@/lib/i18n";
import { Choice, TextField } from "@/components/shared";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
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
import { parseSpans } from "@/lib/ports";
import {
  exitTarget,
  hubForward,
  type ForwardChoice,
  type HubExit,
} from "./hub-model";

/**
 * One kernel forward from this server to the chosen exits over their tunnels,
 * with health monitoring and failover turned on for it.
 */
export function HubForwardDialog({
  exits,
  onDone,
  onClose,
}: {
  exits: HubExit[];
  onDone: () => void;
  onClose: () => void;
}) {
  const t = useT();
  const usable = exits.filter((e) => e.state === "connected" && exitTarget(e));
  const [chosen, setChosen] = useState(
    () => new Set(usable.map((e) => e.node.id)),
  );
  const [choice, setChoice] = useState<ForwardChoice>({
    name: "Exits",
    protocol: "tcp",
    ports: "443",
    strategy: "source",
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const selected = usable.filter((e) => chosen.has(e.node.id));
  const spans = parseSpans(choice.ports, true);
  const problem = !usable.length
    ? t("hubForwardNone")
    : !selected.length
      ? t("hubForwardNone")
      : spans.error || !spans.spans.length
        ? t("hubForwardPortsHelp")
        : "";

  async function create() {
    setBusy(true);
    setError("");
    try {
      await operate({
        action: "create",
        connection: hubForward(choice, selected),
        protect: {
          monitor: true,
          failover: selected.length > 1,
          notify: true,
          enable_health: true,
        },
      });
      onDone();
    } catch (e) {
      setError(errorMessage(e));
      setBusy(false);
    }
  }

  const set = <K extends keyof ForwardChoice>(
    key: K,
    value: ForwardChoice[K],
  ) => setChoice((current) => ({ ...current, [key]: value }));
  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent
        closeLabel={t("close")}
        scrollLayout="body"
        className="dialog-shell sm:max-w-2xl"
      >
        <DialogHeader>
          <DialogTitle>{t("hubForwardTitle")}</DialogTitle>
          <DialogDescription>{t("hubForwardHelp")}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          <FieldGroup>
            {(error || problem) && (
              <Alert variant="destructive">
                <AlertDescription>{error || problem}</AlertDescription>
              </Alert>
            )}
            <div className="grid gap-4 sm:grid-cols-2">
              <TextField
                id="hub-forward-name"
                label={t("name")}
                value={choice.name}
                maxLength={40}
                onChange={(e) => set("name", e.target.value)}
              />
              <TextField
                id="hub-forward-ports"
                label={t("hubForwardPorts")}
                description={t("hubForwardPortsHelp")}
                dir="ltr"
                value={choice.ports}
                onChange={(e) => set("ports", e.target.value)}
              />
              <Choice
                id="hub-forward-protocol"
                label={t("protocol")}
                value={choice.protocol}
                onChange={(v) =>
                  set("protocol", v as ForwardChoice["protocol"])
                }
                choices={[
                  { value: "tcp", label: t("tcp") },
                  { value: "udp", label: t("udp") },
                  { value: "both", label: t("both") },
                ]}
              />
              <Choice
                id="hub-forward-strategy"
                label={t("hubForwardSpread")}
                value={choice.strategy}
                onChange={(v) =>
                  set("strategy", v as ForwardChoice["strategy"])
                }
                choices={[
                  { value: "source", label: t("hubForwardSource") },
                  { value: "roundrobin", label: t("hubForwardRoundrobin") },
                ]}
              />
            </div>
            <fieldset className="flex flex-col gap-2">
              <legend className="mb-2 text-sm font-medium">
                {t("hubForwardExits")}
              </legend>
              <ul className="gre-bulk-list">
                {usable.map((exit) => (
                  <li key={exit.node.id}>
                    <label className="flex min-w-0 items-center gap-3">
                      <Checkbox
                        checked={chosen.has(exit.node.id)}
                        onCheckedChange={(on) =>
                          setChosen((current) => {
                            const next = new Set(current);
                            if (on) next.add(exit.node.id);
                            else next.delete(exit.node.id);
                            return next;
                          })
                        }
                      />
                      <bdi className="truncate">{exit.node.name}</bdi>
                    </label>
                    <bdi
                      dir="ltr"
                      className="shrink-0 font-mono text-xs text-muted-foreground"
                    >
                      {exitTarget(exit)}
                    </bdi>
                  </li>
                ))}
              </ul>
            </fieldset>
          </FieldGroup>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={onClose}>
            {t("cancel")}
          </Button>
          <Button
            disabled={busy || !!problem || !choice.name.trim()}
            onClick={() => void create()}
          >
            {t("hubForwardCreate")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
