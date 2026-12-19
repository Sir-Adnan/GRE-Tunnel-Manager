// Reverse tunnels of this server: both ends at once (quick connect) or this
// end by hand, the list, edits and the copies made before each change.
import { useState } from "react";
import { PageTitle } from "@/components/shared";
import { useLoaded } from "@/features/operations/hooks";
import {
  TunnelHistory,
  type TunnelPoint,
} from "@/features/tunnels/TunnelHistory";
import { TunnelGuide, TunnelPageTools } from "@/features/tunnels/TunnelTools";
import { TunnelWorkspace } from "@/features/tunnels/TunnelWorkspace";
import { parseStart } from "@/features/tunnel-wizard/scenarios";
import type { Inventory, Resource } from "@/lib/api";
import { engineName } from "@/lib/format";
import { useT } from "@/lib/i18n";
import { usePanelRoute } from "@/lib/use-panel-route";
import { transportLabel } from "./engines";
import { ReverseForm } from "./form/ReverseForm";
import { QuickConnect } from "@/features/tunnels/QuickConnect";
import { ReverseEditor } from "./ReverseEditor";
import { ReversePeer } from "./ReversePeer";

type ReversePoint = Omit<TunnelPoint, "name" | "summary"> & {
  saved: Resource;
};

/** A saved tunnel in one line: engine, transport, its port and its far side. */
function summary({ saved: r }: ReversePoint) {
  return [
    engineName(r.engine),
    r.transport && transportLabel(r.engine, r.transport),
    r.bind && r.port && `${r.bind}:${r.port}`,
    r.control &&
      (r.remote ? `${r.remote}:${r.control}` : `control ${r.control}`),
    r.target && `→ ${r.target}`,
  ]
    .filter(Boolean)
    .join(" · ");
}

function ReverseHistory({
  run,
  onClose,
}: {
  run: (request: unknown) => Promise<void>;
  onClose: () => void;
}) {
  const { value, error, reload } = useLoaded<{ points: ReversePoint[] }>(
    "reverse/history",
    () => 0,
  );
  return (
    <TunnelHistory
      points={value?.points.map((p) => ({
        ...p,
        name: p.saved.name,
        summary: summary(p),
      }))}
      error={error}
      restore={async (point) => {
        await run({ action: "reverse-restore", reverse_point: point });
        await reload();
      }}
      onClose={onClose}
    />
  );
}

export function ReversePage({
  inventory,
  run,
  onRefresh,
}: {
  inventory: Inventory;
  run: (request: unknown) => Promise<void>;
  /** Reads the inventory again after a change made outside `run`. */
  onRefresh: () => void;
}) {
  const t = useT();
  // A prepared form (?start=engine:preset:protocol) lives in the address, so
  // the guide, the Lab and the command palette can open it.
  const { params, updateParams } = usePanelRoute();
  const start = parseStart(params.get("start"));
  const [creating, setCreating] = useState(false);
  const [history, setHistory] = useState(false);
  const [task, setTask] = useState<{ resource: Resource; copy: boolean }>();
  const close = () => {
    setCreating(false);
    setTask(undefined);
    if (start) updateParams({ start: "" });
  };
  // A new link is half done: show what the other server needs next.
  const saved = (id: string, peer: boolean) => {
    close();
    if (peer) updateParams({ tunnel: id, detail: "peer" });
  };
  const form = { inventory, run, onClose: close, onSaved: saved };
  return (
    <div className="page-stack">
      <PageTitle
        title={t("reverse")}
        description={t("reverseDesc")}
        action={
          <div className="flex flex-wrap items-center gap-2">
            <TunnelPageTools onHistory={() => setHistory(true)} />
          </div>
        }
      />
      <QuickConnect
        kind="reverse"
        onManual={() => setCreating(true)}
        onChanged={onRefresh}
      />
      <TunnelWorkspace
        kind="reverse"
        inventory={inventory}
        run={run}
        onAdd={() => setCreating(true)}
        onEdit={(resource) => setTask({ resource, copy: false })}
        onDuplicate={(resource) => setTask({ resource, copy: true })}
        renderPeer={(resource) => <ReversePeer resource={resource} />}
      />
      {(creating || start) && (
        <ReverseForm
          key={params.get("start") ?? "new"}
          task={{ kind: "new", start }}
          {...form}
        />
      )}
      {task && <ReverseEditor {...task} {...form} />}
      {history && (
        <ReverseHistory run={run} onClose={() => setHistory(false)} />
      )}
      <TunnelGuide inventory={inventory} />
    </div>
  );
}
