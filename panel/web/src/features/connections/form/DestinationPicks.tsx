// Known destinations as tiles above the address field: one tap adds a GRE
// far end, a joined server or an earlier destination, another takes it out.
import { useContext, useMemo, useState } from "react";
import { Cable, Check, History, Plus, Server } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useNodes } from "@/features/nodes/use-nodes";
import type { Inventory, Target } from "@/lib/api";
import { number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { quickDestinations, type Destination } from "./quick-destinations";

const icons = { gre: Cable, server: Server, recent: History };
const shown = 6;

function Pick({
  one,
  chosen,
  onToggle,
}: {
  one: Destination;
  chosen: boolean;
  onToggle: () => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const Icon = icons[one.kind];
  const uses = t(one.uses === 1 ? "pickUsedOnce" : "pickUsed").replace(
    "{n}",
    number(one.uses, locale),
  );
  return (
    <button
      type="button"
      className="pick"
      aria-pressed={chosen}
      title={`${t(`pick_${one.kind}`)}${one.uses ? ` · ${uses}` : ""}`}
      onClick={onToggle}
    >
      <span className="pick-icon" aria-hidden>
        <Icon />
      </span>
      <span className="pick-text">
        <bdi className="pick-name" dir={one.name ? undefined : "ltr"}>
          {one.name ?? one.ip}
        </bdi>
        <span className="pick-note" data-down={one.down || undefined}>
          {one.down && <>{t("pickDown")} · </>}
          {one.name ? <bdi dir="ltr">{one.ip}</bdi> : uses}
        </span>
      </span>
      <span className="pick-mark" aria-hidden>
        {chosen ? <Check /> : <Plus />}
      </span>
    </button>
  );
}

export function DestinationPicks({
  inventory,
  targets,
  onToggle,
}: {
  inventory: Inventory;
  targets: Target[];
  onToggle: (one: Destination) => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { list } = useNodes();
  const [all, setAll] = useState(false);
  const known = useMemo(
    () => quickDestinations(inventory, list?.nodes),
    [inventory, list],
  );
  if (!known.length) return null;
  const hidden = known.length - shown;
  return (
    <fieldset className="picks">
      <legend>{t("picksTitle")}</legend>
      <p className="field-hint">{t("picksHelp")}</p>
      <div className="picks-grid">
        {(all ? known : known.slice(0, shown)).map((one) => (
          <Pick
            key={one.ip}
            one={one}
            chosen={targets.some((target) => target.ip === one.ip)}
            onToggle={() => onToggle(one)}
          />
        ))}
      </div>
      {hidden > 0 && (
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="self-start"
          aria-expanded={all}
          onClick={() => setAll(!all)}
        >
          {all
            ? t("picksLess")
            : t("picksMore").replace("{n}", number(hidden, locale))}
        </Button>
      )}
    </fieldset>
  );
}
