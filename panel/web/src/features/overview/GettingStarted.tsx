import { useContext, useState } from "react";
import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Circle,
  Loader2,
  Sparkles,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { useLoaded } from "@/features/operations/hooks";
import type { AccessView } from "@/features/settings/access";
import { useLive } from "@/features/traffic/use-live";
import { operate } from "@/lib/api";
import { number } from "@/lib/format";
import { errorMessage, LocaleContext, useT } from "@/lib/i18n";
import { refreshNow } from "@/lib/refresh";
import {
  checklist,
  checklistCollapsed,
  checklistHidden,
  hideChecklist,
  quickRequest,
  type ChecklistInput,
  type ChecklistItem,
} from "./checklist";

type QuickResult = {
  items: { id: string; state: "on" | "already" | "failed"; error?: string }[];
};

/** Health checks, traffic usage and daily backups, turned on together with
 * the settings most servers keep. Each stays a page of its own to adjust. */
function QuickSetup({
  items,
  onDone,
}: {
  items: ChecklistItem[];
  onDone: () => void;
}) {
  const t = useT();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<QuickResult["items"]>([]);
  async function start() {
    setBusy(true);
    setFailed([]);
    try {
      const job = await operate(
        { action: "quick-setup", setup: quickRequest(items) },
        () => undefined,
      );
      const result = job.result as QuickResult;
      const bad = result.items.filter((x) => x.state === "failed");
      setFailed(bad);
      if (!bad.length) toast.success(t("quickDone"));
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setBusy(false);
      onDone();
    }
  }
  return (
    <div className="quick-setup">
      <span className="quick-setup-icon" aria-hidden>
        <Sparkles />
      </span>
      <div className="quick-setup-text">
        <p className="text-sm font-semibold">{t("quickTitle")}</p>
        <ul>
          {items.map((item) => (
            <li key={item.id} data-done={item.done || undefined}>
              {item.done ? (
                <CheckCircle2 aria-hidden />
              ) : (
                <Circle aria-hidden />
              )}
              <span>
                <strong>{t(`quick_${item.quick}`)}</strong>{" "}
                {t(`quick_${item.quick}Help`)}
              </span>
            </li>
          ))}
        </ul>
        {failed.map((x) => (
          <p key={x.id} role="alert" className="text-xs text-destructive-text">
            {t("quickFailed").replace("{name}", t(`quick_${x.id}`))}{" "}
            <bdi dir="auto">{x.error}</bdi>
          </p>
        ))}
      </div>
      <Button onClick={() => void start()} disabled={busy}>
        {busy && <Loader2 data-icon="inline-start" className="animate-spin" />}
        {t("quickStart")}
      </Button>
    </div>
  );
}

/** First-run checklist on the overview. Each step reflects the server's real
 * state. Past the halfway mark it is one line that opens on demand, and it
 * disappears once everything is done or it is hidden. */
export function GettingStarted({
  connections,
  add,
  navigate,
  onChanged,
}: {
  connections: number;
  add: () => void;
  navigate: (page: string, params?: Record<string, string>) => void;
  /** The one-click setup changed what runs: reload what the page shows. */
  onChanged: () => void;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const [hidden, setHidden] = useState(checklistHidden);
  const [open, setOpen] = useState<boolean>();
  const [now] = useState(() => Date.now());
  const live = useLive();
  // Nothing is loaded once the card is hidden.
  const path = (p: string) => (hidden ? "" : p);
  const access = useLoaded<AccessView>(path("access"), () => 0).value;
  const security = useLoaded<ChecklistInput["security"]>(
    path("security"),
    () => 0,
  ).value;
  const health = useLoaded<ChecklistInput["health"]>(path("health"), () => 0);
  const snapshots = useLoaded<ChecklistInput["snapshots"]>(
    path("snapshots"),
    () => 0,
  );
  const notify = useLoaded<ChecklistInput["notify"]>(
    path("notifications"),
    () => 0,
  ).value;
  if (hidden || !access) return null;
  const items = checklist(
    {
      access,
      security,
      connections,
      health: health.value,
      traffic: live.enabled,
      snapshots: snapshots.value,
      notify,
    },
    now,
  );
  const done = items.filter((item) => item.done).length;
  if (done === items.length) return null;
  const quick = items.filter((item) => item.quick);
  const offerQuick = quick.some((item) => !item.done);
  // The steps the one-click setup covers are shown there, not twice.
  const steps = offerQuick ? items.filter((item) => !item.quick) : items;
  const expanded = open ?? !checklistCollapsed(items);
  const percent = Math.round((done / items.length) * 100);
  const progress = t("startProgress")
    .replace("{done}", number(done, locale))
    .replace("{total}", number(items.length, locale));
  const next = steps.find((item) => !item.done);
  const start = (item: ChecklistItem) =>
    item.id === "connection" ? add() : navigate(item.page, item.params);
  return (
    <section
      className="getting-started"
      data-open={expanded || undefined}
      aria-label={t("startTitle")}
    >
      <header className="getting-started-head">
        <svg
          className="getting-started-ring"
          viewBox="0 0 36 36"
          role="progressbar"
          aria-valuemin={0}
          aria-valuemax={items.length}
          aria-valuenow={done}
          aria-label={progress}
        >
          <circle cx="18" cy="18" r="15.5" pathLength={100} />
          <circle
            cx="18"
            cy="18"
            r="15.5"
            pathLength={100}
            strokeDasharray={`${percent} 100`}
          />
          <text x="18" y="18" aria-hidden>
            {done}/{items.length}
          </text>
        </svg>
        <div className="min-w-0 flex-1">
          <h2>{t("startTitle")}</h2>
          <p>
            {expanded || !(next ?? offerQuick)
              ? progress
              : t("startNext").replace(
                  "{step}",
                  t(offerQuick ? "quickTitle" : `start_${next!.id}`),
                )}
          </p>
        </div>
        <Button
          variant="ghost"
          size="sm"
          aria-expanded={expanded}
          aria-label={t(expanded ? "startCollapse" : "startExpand")}
          onClick={() => setOpen(!expanded)}
        >
          <span className="max-sm:hidden">
            {t(expanded ? "startCollapse" : "startExpand")}
          </span>
          <ChevronDown
            data-icon="inline-end"
            className={expanded ? "rotate-180" : ""}
          />
        </Button>
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label={t("startHide")}
          title={t("startHide")}
          onClick={() => {
            hideChecklist(true);
            setHidden(true);
          }}
        >
          <X />
        </Button>
      </header>
      {expanded && (
        <div className="getting-started-body">
          {offerQuick && (
            <QuickSetup
              items={quick}
              onDone={() => {
                void health.reload();
                void snapshots.reload();
                // The live rates ask rarely while collection is off.
                refreshNow("live");
                onChanged();
              }}
            />
          )}
          <ol className="getting-started-list">
            {steps.map((item) => (
              <li key={item.id} data-done={item.done || undefined}>
                {item.done ? (
                  <CheckCircle2
                    aria-hidden
                    className="size-5 shrink-0 text-success-text"
                  />
                ) : (
                  <Circle
                    aria-hidden
                    className="size-5 shrink-0 text-muted-foreground"
                  />
                )}
                <div className="min-w-0 flex-1">
                  <p className="text-sm font-medium">
                    {t(`start_${item.id}`)}
                    {item.done && (
                      <span className="sr-only"> ({t("startDone")})</span>
                    )}
                  </p>
                  {!item.done && (
                    <p className="text-xs text-muted-foreground">
                      {t(`start_${item.id}Help`)}
                    </p>
                  )}
                </div>
                {!item.done && (
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => start(item)}
                  >
                    {t("startSetUp")}
                    <ChevronRight
                      data-icon="inline-end"
                      className="rtl:rotate-180"
                    />
                  </Button>
                )}
              </li>
            ))}
          </ol>
        </div>
      )}
    </section>
  );
}
