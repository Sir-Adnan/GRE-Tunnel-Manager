import { useContext, type ReactNode } from "react";
import {
  ArrowLeftRight,
  BellRing,
  Check,
  CirclePause,
  CircleSlash,
  Cpu,
  HardDriveDownload,
  History,
  Loader2,
  Minus,
  Power,
  RotateCcw,
  Split,
  Waypoints,
  X,
} from "lucide-react";
import { engineName, number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  restoreStages,
  restoreTally,
  type RestoreRun,
  type RestoreState,
  type RestoreStep,
} from "./contract";

const stageIcons: Record<RestoreStep["kind"], ReactNode> = {
  save: <HardDriveDownload />,
  engine: <Cpu />,
  gre: <Waypoints />,
  reverse: <ArrowLeftRight />,
  forward: <Split />,
  traffic: <History />,
  settings: <BellRing />,
};

function StateMark({ state }: { state: RestoreState }) {
  const t = useT();
  return (
    <span className="restore-state">
      {state === "running" ? (
        <Loader2 className="animate-spin" aria-hidden />
      ) : state === "ok" ? (
        <Check aria-hidden />
      ) : state === "failed" ? (
        <X aria-hidden />
      ) : state === "paused" ? (
        <CirclePause aria-hidden />
      ) : state === "off" ? (
        <CircleSlash aria-hidden />
      ) : (
        <Minus aria-hidden />
      )}
      {t(`restoreState_${state}`)}
    </span>
  );
}

function Reason({ step }: { step: RestoreStep }) {
  const t = useT();
  return (
    <p className="restore-reason">
      {step.code && t(step.code)}
      {step.detail && (
        <code className="ltr-value break-words">{step.detail}</code>
      )}
    </p>
  );
}

function StepRow({ step }: { step: RestoreStep }) {
  const name =
    step.kind === "engine" ? engineName(step.engine || step.id) : step.name;
  return (
    <li className="restore-step" data-state={step.state}>
      <div className="flex min-w-0 items-center gap-2">
        <span className="bidi-name me-auto min-w-0 truncate text-body">
          {name || step.id}
        </span>
        <StateMark state={step.state} />
      </div>
      {step.state === "failed" && <Reason step={step} />}
    </li>
  );
}

/**
 * Step 3: the stages while they run, then the result. A stage opens by itself
 * while it works or needs attention; finished ones fold to one line.
 */
export function RestoreProgress({
  run,
  busy,
  warning,
  error,
  onActivate,
  onDone,
  onOpen,
}: {
  run: RestoreRun;
  busy: boolean;
  warning: string;
  error: string;
  /** Turns on what is still off, or tries the failed items again. */
  onActivate: () => void;
  onDone: () => void;
  onOpen: (page: string) => void;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const tally = restoreTally(run);
  const running = busy || tally.running;
  const tone = running
    ? "running"
    : tally.failed
      ? "failed"
      : tally.paused
        ? "paused"
        : "ok";
  const count = (value: number) => number(value, locale);
  const facts = [
    t("restoreCounts")
      .replace("{ok}", count(tally.ok))
      .replace("{total}", count(tally.total)),
  ];
  if (tally.failed)
    facts.push(t("restoreCountFailed").replace("{n}", count(tally.failed)));
  if (tally.off)
    facts.push(t("restoreCountOff").replace("{n}", count(tally.off)));
  return (
    <div className="flex flex-col gap-5">
      <header className="restore-summary" data-state={tone}>
        <span className="restore-ring" aria-hidden>
          <svg viewBox="0 0 48 48">
            <circle cx="24" cy="24" r="20" />
            <circle
              className="restore-ring-value"
              cx="24"
              cy="24"
              r="20"
              pathLength={100}
              strokeDasharray={`${tally.percent} 100`}
            />
          </svg>
          {running ? (
            <span className="tabular-nums">{count(tally.percent)}</span>
          ) : tally.failed ? (
            <X />
          ) : tally.paused ? (
            <CirclePause />
          ) : (
            <Check />
          )}
        </span>
        <div className="min-w-0">
          <h2 className="text-sub font-semibold" aria-live="polite">
            {t(`restoreTitle_${tone}`)}
          </h2>
          <p className="text-body text-muted-foreground">{facts.join(" · ")}</p>
        </div>
      </header>
      <ol className="restore-stages">
        {restoreStages(run).map((stage) => {
          // One unnamed step (saving, traffic, settings) is its own line.
          const single = !stage.steps[0].name;
          const open = stage.state === "failed" || stage.state === "running";
          const row = (
            <>
              <span className="restore-stage-icon" aria-hidden>
                {stageIcons[stage.kind]}
              </span>
              <span className="min-w-0 flex-1 truncate text-body font-medium">
                {t(`restoreStage_${stage.kind}`)}
              </span>
              {!single && (
                <span className="restore-stage-count" dir="ltr">
                  {count(stage.done)}/{count(stage.total)}
                </span>
              )}
              <StateMark state={stage.state} />
            </>
          );
          return (
            <li key={stage.kind} data-state={stage.state}>
              {single ? (
                <>
                  <div className="restore-stage">{row}</div>
                  {stage.state === "failed" && <Reason step={stage.steps[0]} />}
                </>
              ) : (
                <details open={open} key={String(open)}>
                  <summary className="restore-stage">{row}</summary>
                  <ul className="restore-steps">
                    {stage.steps.map((step) => (
                      <StepRow key={step.id} step={step} />
                    ))}
                  </ul>
                </details>
              )}
            </li>
          );
        })}
      </ol>
      {warning && (
        <Alert>
          <AlertDescription>{t(warning)}</AlertDescription>
        </Alert>
      )}
      {error && (
        <Alert variant="destructive" role="alert">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {running ? (
        <p className="text-caption text-muted-foreground">
          {t("restoreKeepsRunning")}
        </p>
      ) : (
        <>
          <p className="max-w-prose text-body text-muted-foreground">
            {t("restorePeers")}
          </p>
          <div className="flex flex-wrap gap-2 border-t pt-4">
            {(tally.failed > 0 || tally.paused > 0) && (
              <Button onClick={onActivate}>
                {tally.failed ? (
                  <RotateCcw data-icon="inline-start" />
                ) : (
                  <Power data-icon="inline-start" />
                )}
                {t(tally.failed ? "restoreRetry" : "restoreTurnOn")}
              </Button>
            )}
            <Button
              variant={tally.failed || tally.paused ? "outline" : "default"}
              onClick={() => onOpen("connections")}
            >
              {t("restoreOpenConnections")}
            </Button>
            <Button variant="ghost" onClick={onDone}>
              {t("restoreClose")}
            </Button>
          </div>
        </>
      )}
    </div>
  );
}
