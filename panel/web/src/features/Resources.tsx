import { useState } from "react";
import { Compass, History as HistoryIcon, ListPlus, Plus } from "lucide-react";
import { ResourceActions } from "./resources/ResourceActions";
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Blank,
  HealthMark,
  PageTitle,
  Status,
  TextField,
} from "@/components/shared";
import { errorMessage, useT } from "@/lib/i18n";
import type { Inventory, Resource } from "@/lib/api";

import { ConfigurationDialog } from "./configuration/ConfigurationDialog";
import { GreCreateDialog } from "@/features/gre/GreCreateDialog";
import { ReverseForm } from "@/features/reverse/ReverseForm";
import { TunnelWizard } from "@/features/tunnel-wizard/TunnelWizard";
import {
  parseStart,
  pairParam,
  startParam,
} from "@/features/tunnel-wizard/scenarios";
import { engineName } from "@/lib/format";
import { usePanelRoute } from "@/lib/use-panel-route";

import { ShieldCheck } from "lucide-react";
import { ActionButton } from "@/components/help";
import { useHealthView } from "@/features/operations/hooks";
import { ProtectionFields } from "@/features/connections/ProtectionFields";
import {
  protectionOf,
  type Protection,
} from "@/features/connections/protection";
import { GreBulkDialog } from "@/features/gre/GreBulkDialog";
import { GreEditDialog } from "@/features/gre/GreEditDialog";
import { GreHistoryDialog } from "@/features/gre/GreHistoryDialog";
import { GreDetails, GreDependents } from "@/features/gre/GreDetails";
import { GreQuality } from "@/features/gre/GreQuality";
import { dependents } from "@/features/gre/model";

export function Resources({
  inventory,
  engine,
  run,
}: {
  inventory: Inventory;
  engine: "gre" | "reverse";
  run: (request: unknown) => Promise<void>;
}) {
  const t = useT();
  const [config, setConfig] = useState<Resource>();
  const [creating, setCreating] = useState(false);
  const [deleting, setDeleting] = useState<Resource>();
  const [busy, setBusy] = useState(false);
  const [renaming, setRenaming] = useState<Resource>();
  const [displayName, setDisplayName] = useState("");
  const [renameError, setRenameError] = useState("");
  const health = useHealthView().value;
  const [protecting, setProtecting] = useState<Resource>();
  const [protect, setProtect] = useState<Protection>(() =>
    protectionOf(undefined),
  );
  const [editing, setEditing] = useState<Resource>();
  const [turningOff, setTurningOff] = useState<Resource>();
  const [bulk, setBulk] = useState(false);
  const [history, setHistory] = useState(false);
  const isGRE = engine === "gre";
  // The guide (?guide=1) and a prepared reverse form (?start=engine:preset:protocol)
  // live in the address, so the command palette and other pages can open them.
  const { params, navigate, updateParams } = usePanelRoute();
  const guide = params.get("guide") === "1";
  const start = isGRE ? undefined : parseStart(params.get("start"));
  const shown = inventory.resources.filter((r) =>
    engine === "gre" ? r.engine === "gre" : r.engine !== "gre",
  );
  const statusOf = (id: string) => {
    if (!health?.settings.enabled || health.settings.ignore?.includes(id))
      return "off" as const;
    return (
      health.owners.find((o) => o.owner === id)?.status ?? ("unknown" as const)
    );
  };
  async function saveProtection() {
    if (!protecting) return;
    setBusy(true);
    try {
      await run({
        action: "health-protect",
        selected: [{ id: protecting.id, revision: "" }],
        protect,
      });
      setProtecting(undefined);
    } catch {
      /* global operation feedback */
    } finally {
      setBusy(false);
    }
  }
  async function turnOff() {
    if (!turningOff) return;
    setBusy(true);
    try {
      await run({ action: "service", service: turningOff.id, verb: "disable" });
      setTurningOff(undefined);
    } catch {
      /* global operation feedback */
    } finally {
      setBusy(false);
    }
  }
  async function remove() {
    if (!deleting) return;
    setBusy(true);
    try {
      await run({
        action: engine === "gre" ? "gre-delete" : "reverse-delete",
        service: deleting.id,
      });
      setDeleting(undefined);
    } catch {
      /* global operation feedback */
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="page-stack">
      <PageTitle
        title={t(engine)}
        description={t(engine === "gre" ? "greDesc" : "reverseDesc")}
        action={
          <div className="flex flex-wrap gap-2">
            {isGRE && (
              <>
                <Button variant="outline" onClick={() => setHistory(true)}>
                  <HistoryIcon data-icon="inline-start" />
                  {t("greHistory")}
                </Button>
                <Button variant="outline" onClick={() => setBulk(true)}>
                  <ListPlus data-icon="inline-start" />
                  {t("greAddMany")}
                </Button>
              </>
            )}
            <Button
              variant="outline"
              className="max-sm:w-9 max-sm:px-0"
              title={t("guideOpenHelp")}
              onClick={() => updateParams({ guide: "1" })}
            >
              <Compass data-icon="inline-start" />
              <span className="max-sm:sr-only">{t("guideOpenShort")}</span>
            </Button>
            <Button onClick={() => setCreating(true)}>
              <Plus data-icon="inline-start" />
              {t("add")}
            </Button>
          </div>
        }
      />
      {shown.length === 0 ? (
        <Card>
          <CardContent>
            <Blank onAdd={() => setCreating(true)} />
          </CardContent>
        </Card>
      ) : (
        <div className="card-grid">
          {shown.map((resource) => (
            <Card key={resource.id}>
              <CardHeader>
                <div className="flex items-center justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-1">
                    <CardTitle className="min-w-0 break-words">
                      {resource.name}
                    </CardTitle>
                  </div>
                  <span className="flex items-center gap-2">
                    <HealthMark status={statusOf(resource.id)} />
                    <Status value={resource.status} />
                  </span>
                </div>
                <CardDescription>
                  <span>
                    <bdi>{engineName(resource.engine)}</bdi> ·{" "}
                    {isGRE &&
                    (resource.role === "kharej" || resource.role === "iran")
                      ? t(
                          resource.role === "kharej"
                            ? "greRoleKharej"
                            : "greRoleIran",
                        )
                      : resource.role === "entrance"
                        ? t("entrance")
                        : resource.role === "destination"
                          ? t("destinationRole")
                          : resource.role}
                    {resource.peer && (
                      <>
                        {" → "}
                        <bdi dir="ltr">{resource.peer}</bdi>
                      </>
                    )}
                  </span>
                </CardDescription>
              </CardHeader>
              <CardContent>
                {isGRE ? (
                  <>
                    <GreDetails
                      resource={resource}
                      dependents={dependents(resource, inventory.connections)}
                    />
                    <GreQuality
                      id={resource.id}
                      name={resource.name}
                      view={health}
                    />
                  </>
                ) : (
                  <>
                    <code
                      className="break-all text-xs text-muted-foreground"
                      dir="ltr"
                    >
                      {resource.id}
                    </code>
                    {resource.interface && (
                      <p className="mt-3 text-sm">
                        <bdi>{resource.interface}</bdi>
                      </p>
                    )}
                  </>
                )}
              </CardContent>
              <CardFooter>
                <ResourceActions
                  resource={resource}
                  run={run}
                  onConfig={() => setConfig(resource)}
                  onRename={() => {
                    setRenaming(resource);
                    setDisplayName(resource.name);
                    setRenameError("");
                  }}
                  onEdit={isGRE ? () => setEditing(resource) : undefined}
                  onTurnOff={isGRE ? () => setTurningOff(resource) : undefined}
                  onDelete={() => setDeleting(resource)}
                />
                <ActionButton
                  variant="ghost"
                  size="icon"
                  label={`${t("protectTitle")} · ${resource.name}`}
                  onClick={() => {
                    setProtect(protectionOf(health?.settings, resource.id));
                    setProtecting(resource);
                  }}
                >
                  <ShieldCheck />
                </ActionButton>
              </CardFooter>
            </Card>
          ))}
        </div>
      )}
      <Dialog
        open={Boolean(protecting)}
        onOpenChange={(open) => !open && !busy && setProtecting(undefined)}
      >
        <DialogContent closeLabel={t("close")} className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>
              {t("protectTitle")} · {protecting?.name}
            </DialogTitle>
            <DialogDescription>{t("protectHelp")}</DialogDescription>
          </DialogHeader>
          <ProtectionFields
            settings={health?.settings}
            value={protect}
            onChange={setProtect}
          />
          <DialogFooter>
            <Button
              variant="outline"
              disabled={busy}
              onClick={() => setProtecting(undefined)}
            >
              {t("cancel")}
            </Button>
            <Button disabled={busy} onClick={() => void saveProtection()}>
              {t(busy ? "working" : "save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      {config && (
        <ConfigurationDialog
          resource={{
            id: config.id,
            revision: config.revision || "",
            name: config.name,
          }}
          run={run}
          onClose={() => setConfig(undefined)}
        />
      )}
      {editing && (
        <GreEditDialog
          resource={editing}
          run={run}
          onClose={() => setEditing(undefined)}
        />
      )}
      {bulk && (
        <GreBulkDialog
          inventory={inventory}
          run={run}
          onClose={() => setBulk(false)}
        />
      )}
      {history && (
        <GreHistoryDialog run={run} onClose={() => setHistory(false)} />
      )}
      <Dialog
        open={Boolean(turningOff)}
        onOpenChange={(open) => !open && !busy && setTurningOff(undefined)}
      >
        <DialogContent closeLabel={t("close")}>
          <DialogHeader>
            <DialogTitle>
              {t("greTurnOffTitle").replace("{name}", turningOff?.name ?? "")}
            </DialogTitle>
            <DialogDescription>{t("greTurnOffHelp")}</DialogDescription>
          </DialogHeader>
          {turningOff && (
            <GreDependents
              list={dependents(turningOff, inventory.connections)}
            />
          )}
          <DialogFooter>
            <Button
              variant="outline"
              disabled={busy}
              onClick={() => setTurningOff(undefined)}
            >
              {t("cancel")}
            </Button>
            <Button
              variant="destructive"
              disabled={busy}
              onClick={() => void turnOff()}
            >
              {t(busy ? "working" : "greTurnOff")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      {creating && isGRE && (
        <GreCreateDialog
          inventory={inventory}
          run={run}
          onClose={() => setCreating(false)}
        />
      )}
      {(creating || start) && !isGRE && (
        <ReverseForm
          inventory={inventory}
          start={start}
          run={run}
          onClose={() => {
            setCreating(false);
            updateParams({ start: "" });
          }}
        />
      )}
      {guide && (
        <TunnelWizard
          inventory={inventory}
          onClose={() => updateParams({ guide: "" })}
          onPick={(pick, both) =>
            both
              ? navigate("nodes", { tab: "pairs", pair: pairParam(pick) })
              : pick.kind === "gre"
                ? navigate("connections", { wizard: "gre" })
                : navigate("reverse", { start: startParam(pick) })
          }
        />
      )}
      <Dialog
        open={Boolean(renaming)}
        onOpenChange={(open) => !open && !busy && setRenaming(undefined)}
      >
        <DialogContent closeLabel={t("close")}>
          <DialogHeader>
            <DialogTitle>{t("renameDisplay")}</DialogTitle>
            <DialogDescription>{t("renameHelp")}</DialogDescription>
          </DialogHeader>
          <form
            id="rename-resource"
            onSubmit={async (e) => {
              e.preventDefault();
              if (!renaming) return;
              setBusy(true);
              setRenameError("");
              try {
                await run({
                  action: "resource-rename",
                  resource_name: {
                    id: renaming.id,
                    revision: renaming.revision,
                    name: displayName,
                  },
                });
                setRenaming(undefined);
              } catch (e) {
                setRenameError(errorMessage(e));
              } finally {
                setBusy(false);
              }
            }}
          >
            <TextField
              id="resource-display-name"
              label={t("name")}
              value={displayName}
              maxLength={40}
              pattern="[a-zA-Z0-9][a-zA-Z0-9_. \-]{0,39}"
              onChange={(e) => setDisplayName(e.target.value)}
            />
            {renameError && (
              <p role="alert" className="mt-3 text-sm text-destructive">
                {renameError}
              </p>
            )}
          </form>
          <DialogFooter>
            <Button
              variant="outline"
              disabled={busy}
              onClick={() => setRenaming(undefined)}
            >
              {t("cancel")}
            </Button>
            <Button type="submit" form="rename-resource" disabled={busy}>
              {t(busy ? "working" : "save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      <Dialog
        open={Boolean(deleting)}
        onOpenChange={(open) => !open && !busy && setDeleting(undefined)}
      >
        <DialogContent closeLabel={t("close")}>
          <DialogHeader>
            <DialogTitle>
              {t("delete")} · {deleting?.name}
            </DialogTitle>
            <DialogDescription>
              {t(isGRE ? "greDeleteSaved" : "reviewDesc")}
            </DialogDescription>
          </DialogHeader>
          <code dir="ltr">{deleting?.id}</code>
          {isGRE && deleting && (
            <GreDependents
              blocked
              list={dependents(deleting, inventory.connections)}
            />
          )}
          <DialogFooter>
            <Button
              variant="outline"
              disabled={busy}
              onClick={() => setDeleting(undefined)}
            >
              {t("cancel")}
            </Button>
            <Button
              variant="destructive"
              disabled={
                busy ||
                (isGRE &&
                  deleting !== undefined &&
                  dependents(deleting, inventory.connections).length > 0)
              }
              onClick={remove}
            >
              {t(busy ? "working" : "delete")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
