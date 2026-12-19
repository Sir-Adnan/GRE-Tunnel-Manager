import { filterConnections } from "@/lib/connection-filters";
import { useState } from "react";
import { Layers3, Plus, Copy, Check } from "lucide-react";
import { GroupGuide } from "./GroupGuide";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
  DialogBody,
  DialogFooter,
  DialogHeader,
} from "@/components/ui/dialog";
import { TextField } from "@/components/shared";
import { type Inventory, type Connection } from "@/lib/api";
import { useT } from "@/lib/i18n";
import { useDiscardChanges } from "@/lib/use-discard-changes";
import { useHealthView } from "@/features/operations/hooks";
import { GroupCard } from "./GroupCard";
import { GroupReview } from "./GroupReview";
import { GroupTargets } from "./GroupTargets";
import { groups, initial, problem, operation, type Draft } from "./plan";
import "./groups.css";

type Props = {
  inventory: Inventory;
  run: (request: unknown) => Promise<void>;
  close: () => void;
};
export default function DestinationGroups({ inventory, run, close }: Props) {
  const t = useT();
  // Freeze the full inventory once. A background refresh must never silently
  // update the revisions behind a reviewed group.
  const [rows] = useState(() =>
    inventory.connections.filter(
      (c) => c.engine === "nftables" && !c.targets.some((t) => t.return_at),
    ),
  );
  const [draft, setDraft] = useState<Draft>();
  const [step, setStep] = useState(0);
  const [safe, setSafe] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [dirty, setDirty] = useState(false);
  const { requestClose, confirmation } = useDiscardChanges(
    dirty && !busy,
    close,
  );
  const health = useHealthView().value;
  const byName = groups(rows);
  const available = rows.some((row) => !row.destination_group);
  function open(name = "", mode: Draft["mode"] = "group") {
    setDraft(initial(rows, name, mode));
    setStep(["cancel", "dissolve"].includes(mode) ? 2 : 0);
    setError("");
    setSafe(0);
  }
  function change(patch: Partial<Draft>) {
    if (draft) {
      setDraft({ ...draft, ...patch });
      setDirty(true);
      setError("");
    }
  }
  function back() {
    setError("");
    if (step > 0 && draft?.mode !== "dissolve" && draft?.mode !== "cancel")
      setStep(step - 1);
    else if (dirty) requestClose();
    else setDraft(undefined);
  }
  async function next() {
    if (!draft || busy) return;
    const issue = problem(rows, draft, Math.floor(Date.now() / 1000));
    if (issue && (step > 0 || ["dgChoose", "dgNameHint"].includes(issue))) {
      setError(t(issue));
      return;
    }
    if (step < 2) {
      setError("");
      setStep(step + 1);
      return;
    }
    setBusy(true);
    try {
      await run(operation(rows, draft, safe));
      close();
    } catch {
      setError(t("dgFailed"));
    } finally {
      setBusy(false);
    }
  }
  const labels = ["dgMembers", "stepDestinations", "dgReview"];
  const editing = draft?.mode === "group" || draft?.mode === "template";
  return (
    <>
      <Dialog
        open
        onOpenChange={(open) => {
          if (!open && !busy) requestClose();
        }}
      >
        <DialogContent
          closeLabel={t("close")}
          className="dg-dialog dialog-steady sm:max-w-3xl"
        >
          <DialogHeader>
            <div className="flex min-w-0 items-center gap-3">
              <span className="engine-icon is-primary">
                <Layers3 className="size-5" />
              </span>
              <div className="min-w-0">
                <DialogTitle>
                  {draft ? t(labels[step]) : t("dgTitle")}
                </DialogTitle>
                <DialogDescription>
                  {draft ? (
                    <>
                      <bdi>
                        {draft.name ||
                          draft.previous ||
                          t(draft.mode === "template" ? "dgOnce" : "dgNew")}
                      </bdi>
                      {editing && (
                        <>
                          {" "}
                          · <bdi dir="ltr">{step + 1} / 3</bdi>
                        </>
                      )}
                    </>
                  ) : (
                    t("dgIntro")
                  )}
                </DialogDescription>
              </div>
            </div>
            {editing && (
              <div className="mt-3 flex gap-1" aria-hidden>
                {labels.map((label, i) => (
                  <span
                    key={label}
                    className={
                      "h-1 flex-1 rounded-full " +
                      (i <= step ? "bg-primary" : "bg-muted")
                    }
                  />
                ))}
              </div>
            )}
          </DialogHeader>
          <DialogBody key={draft ? step : "list"}>
            {!draft ? (
              <div className="grid min-w-0 gap-4">
                {!rows.length ? (
                  <p className="field-hint">{t("dgNeed")}</p>
                ) : (
                  <GroupGuide />
                )}
                {inventory.connections.some((c) =>
                  c.targets.some((t) => t.return_at),
                ) && <p className="field-hint">{t("paScheduled")}</p>}
                {!available && rows.length > 0 && (
                  <p className="field-hint">{t("dgNone")}</p>
                )}
                {[...byName].map(([name, members]) => (
                  <GroupCard
                    key={name}
                    name={name}
                    members={members}
                    health={health}
                    open={open}
                  />
                ))}
              </div>
            ) : step === 0 ? (
              <Members rows={rows} draft={draft} change={change} />
            ) : step === 1 ? (
              <GroupTargets rows={rows} draft={draft} change={change} />
            ) : (
              <GroupReview
                rows={rows}
                draft={draft}
                safe={safe}
                onSafe={setSafe}
              />
            )}
          </DialogBody>
          <DialogFooter>
            {error && (
              <p role="alert" className="field-error w-full">
                {error}
              </p>
            )}
            {!draft ? (
              <>
                <Button
                  variant="outline"
                  disabled={!available}
                  onClick={() => open("", "template")}
                >
                  <Copy />
                  {t("dgOnce")}
                </Button>
                <Button disabled={!available} onClick={() => open()}>
                  <Plus />
                  {t("dgNew")}
                </Button>
              </>
            ) : (
              <>
                <Button variant="outline" disabled={busy} onClick={back}>
                  {t("back")}
                </Button>
                <Button disabled={busy} onClick={() => void next()}>
                  {step === 2 ? (
                    <>
                      <Check />
                      {t("dgApply")}
                    </>
                  ) : (
                    t(step === 1 ? "dgReview" : "next")
                  )}
                </Button>
              </>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
      {confirmation}
    </>
  );
}

function Members({
  rows,
  draft,
  change,
}: {
  rows: Connection[];
  draft: Draft;
  change: (patch: Partial<Draft>) => void;
}) {
  const t = useT();
  const [query, setQuery] = useState("");
  const free = rows.filter(
    (c) => !c.destination_group || c.destination_group === draft.previous,
  );
  const selected = new Set(draft.members);
  return (
    <div className="grid min-w-0 gap-4">
      {draft.mode === "group" ? (
        <TextField
          id="group-name"
          label={t("dgName")}
          dir="ltr"
          value={draft.name}
          placeholder="DE-Reality"
          maxLength={32}
          onChange={(e) => change({ name: e.target.value.trim() })}
        />
      ) : (
        <p className="field-hint">{t("dgOnceHint")}</p>
      )}
      <p className="field-hint">{t("dgMembersHint")}</p>
      {free.length > 6 && (
        <TextField
          id="group-search"
          label={t("search")}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
      )}
      <div className="flex flex-wrap items-center justify-between gap-2 text-sm font-medium">
        <span>
          {t("dgMembers")} ·{" "}
          <bdi dir="ltr">
            {draft.members.length} / {free.length}
          </bdi>
        </span>
        <Button
          variant="ghost"
          size="sm"
          onClick={() =>
            change({
              members:
                selected.size === free.length ? [] : free.map((c) => c.id),
            })
          }
        >
          {t(selected.size === free.length ? "dgClear" : "dgAll")}
        </Button>
      </div>
      <div className="grid min-w-0 gap-2 sm:grid-cols-2">
        {filterConnections(free, { query }).map((c) => {
          const picked = selected.has(c.id);
          return (
            <button
              key={c.id}
              type="button"
              className="dg-member"
              aria-pressed={picked}
              onClick={() =>
                change({
                  members: picked
                    ? draft.members.filter((id) => id !== c.id)
                    : [...draft.members, c.id],
                })
              }
            >
              <span className="grid min-w-0 gap-1">
                <bdi className="text-sm font-semibold wrap-anywhere">
                  {c.name}
                </bdi>
                <bdi
                  dir="ltr"
                  className="font-mono text-xs text-muted-foreground"
                >
                  {c.protocol.toUpperCase()} · {c.ports}
                </bdi>
                <span className="text-xs text-muted-foreground">
                  {t("dgTargetCount").replace("{n}", String(c.targets.length))}{" "}
                  · {t(c.enabled ? "dgLive" : "disabled")}
                </span>
              </span>
              {picked ? <Check /> : <Plus />}
            </button>
          );
        })}
      </div>
      {!free.length && (
        <p role="status" className="field-hint">
          {t("dgNone")}
        </p>
      )}
    </div>
  );
}
