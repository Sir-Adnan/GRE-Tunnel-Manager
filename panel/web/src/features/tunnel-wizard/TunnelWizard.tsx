import { useContext, useEffect, useState } from "react";
import {
  ArrowLeftRight,
  ArrowUpFromLine,
  Ban,
  EyeOff,
  Layers,
  Lightbulb,
  Radio,
  UserRound,
  Waypoints,
} from "lucide-react";
import type { ReactNode } from "react";
import { OptionCards, type OptionTag } from "@/components/OptionCards";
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
import { LocaleContext, useT } from "@/lib/i18n";
import { engineName } from "@/lib/format";
import { api, type Inventory } from "@/lib/api";
import type { Listing } from "@/features/nodes/types";
import { transportIcon } from "@/features/reverse/icons";
import { transportLabel, transportsOf } from "@/features/reverse/engines";
import {
  SCENARIOS,
  pickId,
  scenario as scenarioOf,
  type Pick,
  type ScenarioId,
} from "./scenarios";

const ICONS: Record<ScenarioId, ReactNode> = {
  standard: <Waypoints />,
  gre_blocked: <Ban />,
  upload_cut: <ArrowUpFromLine />,
  filtered: <EyeOff />,
  many: <Layers />,
  udp: <Radio />,
  client_ip: <UserRound />,
};

/**
 * "New tunnel": the operator names the situation, the guide suggests the
 * method that fits it best (measured, where we have numbers) and the
 * alternatives, then opens the matching setup already filled in. It decides
 * nothing on its own and changes nothing on the server.
 */
export function TunnelWizard({
  inventory,
  onPick,
  onClose,
}: {
  inventory: Inventory;
  /** both: set up both servers through the hub instead of this one. */
  onPick: (pick: Pick, both?: boolean) => void;
  onClose: () => void;
}) {
  const t = useT();
  // With two servers in the hub, the guide can set up both ends at once.
  const [hub, setHub] = useState(false);
  useEffect(() => {
    let live = true;
    api<Listing>("nodes")
      .then((list) => {
        const ready = list.nodes.filter(
          (n) =>
            n.status === "online" &&
            n.capabilities.includes("connections.pair.v1"),
        );
        if (live) setHub(list.enabled && ready.length >= 2);
      })
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, []);
  const locale = useContext(LocaleContext);
  const [step, setStep] = useState<"situation" | "method">("situation");
  const [situation, setSituation] = useState<ScenarioId>("standard");
  const picks = scenarioOf(situation)?.picks ?? [];
  const [chosen, setChosen] = useState("");
  const selected = picks.find((pick) => pickId(pick) === chosen) ?? picks[0];
  const installed = new Set(
    inventory.components.filter((c) => c.installed).map((c) => c.id),
  );
  const presets = inventory.presets || [];

  function card(pick: Pick, index: number) {
    const tags: OptionTag[] =
      index === 0 ? [{ text: t("guideRecommended"), tone: "recommended" }] : [];
    if (pick.kind === "gre")
      return {
        id: pickId(pick),
        icon: <Waypoints />,
        value: "GRE",
        title: t("guideGreTitle"),
        help: t(
          situation === "client_ip" ? "guideGreClientIP" : "guideGreHelp",
        ),
        tags,
      };
    const preset = presets.find((item) => item.id === pick.preset);
    const transport = transportsOf(pick.engine).find(
      (item) => item.value === preset?.transport,
    );
    if (!installed.has(pick.engine))
      tags.push({ text: t("notInstalled"), tone: "warning" });
    if (pick.protocol) tags.push({ text: t(pick.protocol) });
    return {
      id: pickId(pick),
      icon: transportIcon(transport?.traits ?? []),
      value: transportLabel(pick.engine, preset?.transport ?? ""),
      title: `${engineName(pick.engine)} · ${
        preset ? preset.label[locale] || preset.label.en : pick.preset
      }`,
      help: preset ? preset.help[locale] || preset.help.en : undefined,
      tags,
    };
  }

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent
        closeLabel={t("close")}
        scrollLayout="body"
        className="dialog-shell sm:max-w-3xl"
      >
        <DialogHeader>
          <DialogTitle>{t("guideTitle")}</DialogTitle>
          <DialogDescription>
            {t(step === "situation" ? "guideIntro" : "guideMethodIntro")}
          </DialogDescription>
          <p className="guide-step" aria-live="polite">
            {t("guideStep")
              .replace("{step}", step === "situation" ? "1" : "2")
              .replace("{total}", "2")}
          </p>
        </DialogHeader>
        <DialogBody key={step}>
          {step === "situation" ? (
            <OptionCards
              name="guide-situation"
              label={t("guideSituation")}
              value={situation}
              columns={2}
              options={SCENARIOS.map(({ id }) => ({
                id,
                icon: ICONS[id],
                title: t(`guide_${id}`),
                help: t(`guideHelp_${id}`),
              }))}
              onChange={(id) => {
                setSituation(id);
                setChosen("");
              }}
            />
          ) : (
            <div className="flex flex-col gap-4">
              <div className="guide-why">
                <Lightbulb aria-hidden />
                <p>{t(`guideWhy_${situation}`)}</p>
              </div>
              <OptionCards
                name="guide-method"
                label={t("guideMethod")}
                value={selected ? pickId(selected) : undefined}
                columns={2}
                options={picks.map(card)}
                onChange={setChosen}
              />
            </div>
          )}
        </DialogBody>
        <DialogFooter>
          {step === "situation" ? (
            <>
              <Button variant="outline" onClick={onClose}>
                {t("cancel")}
              </Button>
              <Button onClick={() => setStep("method")}>{t("next")}</Button>
            </>
          ) : (
            <>
              <Button variant="outline" onClick={() => setStep("situation")}>
                {t("back")}
              </Button>
              {hub && (
                <Button
                  variant="secondary"
                  disabled={!selected}
                  onClick={() => selected && onPick(selected, true)}
                >
                  <ArrowLeftRight data-icon="inline-start" />
                  {t("guideOpenBoth")}
                </Button>
              )}
              <Button
                disabled={!selected}
                onClick={() => selected && onPick(selected)}
              >
                {t(selected?.kind === "gre" ? "guideOpenGre" : "guideOpen")}
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
