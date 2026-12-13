// What both tunnel pages offer in their header: the restore points and the
// guide that picks a tunnel kind. The guide lives in the address (?guide=1),
// so the command palette and other pages can open it.
import { Compass, History } from "lucide-react";
import { Button } from "@/components/ui/button";
import { pairParam, startParam } from "@/features/tunnel-wizard/scenarios";
import { TunnelWizard } from "@/features/tunnel-wizard/TunnelWizard";
import type { Inventory } from "@/lib/api";
import { useT } from "@/lib/i18n";
import { usePanelRoute } from "@/lib/use-panel-route";

/** On phones each is its icon alone. */
const short = "max-sm:w-11 max-sm:gap-0 max-sm:px-0!";

export function TunnelPageTools({ onHistory }: { onHistory: () => void }) {
  const t = useT();
  const { updateParams } = usePanelRoute();
  return (
    <>
      <Button
        variant="outline"
        className={short}
        title={t("greHistory")}
        onClick={onHistory}
      >
        <History data-icon="inline-start" />
        <span className="max-sm:sr-only">{t("greHistory")}</span>
      </Button>
      <Button
        variant="outline"
        className={short}
        title={t("guideOpenHelp")}
        onClick={() => updateParams({ guide: "1" })}
      >
        <Compass data-icon="inline-start" />
        <span className="max-sm:sr-only">{t("guideOpenShort")}</span>
      </Button>
    </>
  );
}

export function TunnelGuide({ inventory }: { inventory: Inventory }) {
  const { params, updateParams, navigate } = usePanelRoute();
  if (params.get("guide") !== "1") return null;
  return (
    <TunnelWizard
      inventory={inventory}
      onClose={() => updateParams({ guide: "" })}
      onPick={(pick, both) =>
        both
          ? navigate("nodes", { tab: "links", pair: pairParam(pick) })
          : pick.kind === "gre"
            ? navigate("connections", { wizard: "gre" })
            : navigate("reverse", { start: startParam(pick) })
      }
    />
  );
}
