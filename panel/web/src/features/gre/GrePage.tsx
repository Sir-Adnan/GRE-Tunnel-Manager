// GRE tunnels of this server: the list, one or several new ones, edits and the
// copies made before each change.
import { useState } from "react";
import { ListPlus } from "lucide-react";
import { QuickConnect } from "@/features/tunnels/QuickConnect";
import { PageTitle } from "@/components/shared";
import { Button } from "@/components/ui/button";
import { useLoaded } from "@/features/operations/hooks";
import {
  TunnelHistory,
  type TunnelPoint,
} from "@/features/tunnels/TunnelHistory";
import { TunnelGuide, TunnelPageTools } from "@/features/tunnels/TunnelTools";
import { TunnelWorkspace } from "@/features/tunnels/TunnelWorkspace";
import type { Inventory, Resource } from "@/lib/api";
import { useT } from "@/lib/i18n";
import { GreBulkDialog } from "./GreBulkDialog";
import { GreCreateDialog } from "./GreCreateDialog";
import { GreEditDialog } from "./GreEditDialog";
import { GrePeer } from "./GrePeer";

type GrePoint = Omit<TunnelPoint, "name" | "summary"> & {
  id: number;
  remote: string;
  bind: string;
  mtu?: number;
  inner: string;
  name?: string;
};

function GreHistory({
  run,
  onClose,
}: {
  run: (request: unknown) => Promise<void>;
  onClose: () => void;
}) {
  const { value, error, reload } = useLoaded<{ points: GrePoint[] }>(
    "gre/history",
    () => 0,
  );
  return (
    <TunnelHistory
      points={value?.points.map((p) => ({
        ...p,
        name: p.name || `GRE ${p.id}`,
        summary: `${p.bind} → ${p.remote} · ${p.inner}/30${p.mtu ? ` · MTU ${p.mtu}` : ""}`,
      }))}
      error={error}
      restore={async (point) => {
        await run({ action: "gre-restore", gre_point: point });
        await reload();
      }}
      onClose={onClose}
    />
  );
}

export function GrePage({
  inventory,
  run,
  onRefresh,
}: {
  inventory: Inventory;
  run: (request: unknown) => Promise<void>;
  onRefresh: () => void;
}) {
  const t = useT();
  const [open, setOpen] = useState<"new" | "many" | "history">();
  const [editing, setEditing] = useState<Resource>();
  const close = () => setOpen(undefined);
  return (
    <div className="page-stack">
      <PageTitle
        title={t("gre")}
        description={t("greDesc")}
        action={
          <div className="flex flex-wrap items-center gap-2">
            <TunnelPageTools onHistory={() => setOpen("history")} />
            <Button
              variant="outline"
              className="max-sm:w-11 max-sm:gap-0 max-sm:px-0!"
              title={t("greAddMany")}
              onClick={() => setOpen("many")}
            >
              <ListPlus data-icon="inline-start" />
              <span className="max-sm:sr-only">{t("greAddMany")}</span>
            </Button>
          </div>
        }
      />
      <QuickConnect
        kind="gre"
        onManual={() => setOpen("new")}
        onChanged={onRefresh}
      />
      <TunnelWorkspace
        kind="gre"
        inventory={inventory}
        run={run}
        onAdd={() => setOpen("new")}
        onEdit={setEditing}
        renderPeer={(resource) => <GrePeer resource={resource} />}
      />
      {open === "new" && (
        <GreCreateDialog inventory={inventory} run={run} onClose={close} />
      )}
      {open === "many" && (
        <GreBulkDialog inventory={inventory} run={run} onClose={close} />
      )}
      {open === "history" && <GreHistory run={run} onClose={close} />}
      {editing && (
        <GreEditDialog
          resource={editing}
          addresses={inventory.host.addresses}
          run={run}
          onClose={() => setEditing(undefined)}
        />
      )}
      <TunnelGuide inventory={inventory} />
    </div>
  );
}
