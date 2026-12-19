import { lazy, Suspense, useId, useState } from "react";
import { ChevronDown, Split } from "lucide-react";
import { Skeleton } from "@/components/ui/skeleton";
import { useT } from "@/lib/i18n";
import type { Connection } from "@/lib/api";
import type { HealthView } from "../../operations/types";

const Scenario = lazy(() => import("./ScenarioPreview"));

export function ScenarioPanel({
  row,
  health,
}: {
  row: Connection;
  health?: HealthView;
}) {
  const [open, setOpen] = useState(false);
  const t = useT();
  const id = useId();
  if (
    row.engine !== "nftables" ||
    row.targets.length < 2 ||
    row.resolved?.length
  )
    return null;
  return (
    <section className="min-w-0 rounded-2xl border bg-card text-card-foreground">
      <button
        type="button"
        className="flex min-h-12 w-full items-center gap-2.5 rounded-2xl px-3 py-2 text-start text-sm font-semibold focus-visible:ring-2 focus-visible:ring-ring sm:px-4"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen(!open)}
      >
        <span className="grid size-8 shrink-0 place-items-center rounded-lg bg-primary/10 text-primary">
          <Split className="size-4" aria-hidden />
        </span>
        <span className="min-w-0 flex-1">
          {t("simTitle")}
          <span className="block text-xs font-normal text-muted-foreground sm:ms-3 sm:inline">
            {t("simLocal")}
          </span>
        </span>
        <ChevronDown
          className={open ? "size-4 shrink-0 rotate-180" : "size-4 shrink-0"}
          aria-hidden
        />
      </button>
      <div id={id} hidden={!open}>
        {open && (
          <Suspense fallback={<Skeleton className="mx-3 mb-3 h-32" />}>
            <Scenario row={row} health={health} />
          </Suspense>
        )}
      </div>
    </section>
  );
}
