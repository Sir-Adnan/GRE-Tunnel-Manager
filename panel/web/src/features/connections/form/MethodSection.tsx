// What carries the traffic. It can change on a saved connection too; a card
// then says what the new engine keeps and what it does differently.
import { Route } from "lucide-react";
import { ChoiceCards } from "@/components/ChoiceCards";
import { FormSection } from "@/components/FormSection";
import { Choice, EngineGlyph } from "@/components/shared";
import type { Inventory } from "@/lib/api";
import { engineName } from "@/lib/format";
import { useT } from "@/lib/i18n";
import { EngineChangeCard } from "./EngineChangeCard";
import type { ConnectionDraft } from "./useConnectionDraft";

/** Engines with a one-line explanation; others fall back to a select. */
const described = ["nftables", "iptables", "haproxy", "realm"];

export function MethodSection({
  draft,
  inventory,
  engines,
  editing,
}: {
  draft: ConnectionDraft;
  inventory: Inventory;
  engines?: string[];
  editing: boolean;
}) {
  const t = useT();
  const { value, start, changeEngine } = draft;
  if (value.destination_group)
    return (
      <p className="field-hint">
        {t("dgLocked")} · <bdi>{value.destination_group}</bdi> · nftables
      </p>
    );
  const available = inventory.capabilities.filter(
    (cap) => !engines || engines.includes(cap.id),
  );
  const cards =
    available.length <= 4 &&
    available.every((cap) => described.includes(cap.id));
  const tag = (id: string) =>
    editing && start?.engine === id
      ? t("engineCurrent")
      : inventory.components.find((c) => c.id === id)?.installed === false
        ? t("notInstalled")
        : undefined;
  return (
    <FormSection
      icon={<Route />}
      title={t("sectionMethod")}
      description={t(start ? "sectionMethodEditHelp" : "sectionMethodHelp")}
    >
      {cards ? (
        <ChoiceCards
          name="engine"
          label={t("method")}
          value={value.engine}
          compact
          choices={available.map((cap) => ({
            id: cap.id,
            icon: <EngineGlyph engine={cap.id} />,
            title: engineName(cap.id),
            help: t(`engineBlurb_${cap.id}`),
            note: tag(cap.id),
          }))}
          onChange={changeEngine}
        />
      ) : (
        <Choice
          id="engine"
          label={t("method")}
          labelHidden
          value={value.engine}
          choices={available.map((cap) => ({
            value: cap.id,
            label: engineName(cap.id),
          }))}
          onChange={changeEngine}
        />
      )}
      {start && (
        <EngineChangeCard
          from={start}
          to={value}
          onUndo={() => changeEngine(start.engine)}
        />
      )}
    </FormSection>
  );
}
