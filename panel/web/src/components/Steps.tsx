import type { ReactNode } from "react";
import { Check } from "lucide-react";
import { useT } from "@/lib/i18n";

export type Step = {
  id: string;
  title: ReactNode;
  help?: ReactNode;
  done?: boolean;
  /** Controls for this step: a button, a field or a command. */
  children?: ReactNode;
};

/**
 * A numbered setup guide. Finished steps show a check; the first unfinished
 * one is marked current, so a returning user sees where they stopped.
 */
export function Steps({ steps, label }: { steps: Step[]; label: string }) {
  const t = useT();
  const current = steps.findIndex((step) => !step.done);
  return (
    <ol className="steps" aria-label={label}>
      {steps.map((step, index) => {
        const state = step.done
          ? "done"
          : index === current
            ? "current"
            : "todo";
        return (
          <li
            key={step.id}
            className="step"
            data-state={state}
            aria-current={state === "current" ? "step" : undefined}
          >
            <span className="step-mark" aria-hidden>
              {step.done ? <Check /> : index + 1}
            </span>
            <div className="step-body">
              <p className="step-title">
                {step.title}
                {step.done && (
                  <span className="sr-only"> · {t("stepDone")}</span>
                )}
              </p>
              {step.help && <p className="step-help">{step.help}</p>}
              {step.children}
            </div>
          </li>
        );
      })}
    </ol>
  );
}
