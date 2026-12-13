// The numbered steps in the form's header. A step that was reached opens
// with one click; a saved connection can open any of them.
import { Check } from "lucide-react";
import { useT } from "@/lib/i18n";

export function FormSteps({
  steps,
  step,
  reached,
  onStep,
}: {
  /** Message keys. */
  steps: readonly string[];
  step: number;
  /** The last step that may be opened. */
  reached: number;
  onStep: (index: number) => void;
}) {
  const t = useT();
  return (
    <ol className="form-steps" aria-label={t("connectionSections")}>
      {steps.map((key, index) => (
        <li
          key={key}
          aria-current={index === step ? "step" : undefined}
          data-state={
            index === step
              ? "current"
              : index < step
                ? "done"
                : index <= reached
                  ? "open"
                  : "next"
          }
        >
          <button
            type="button"
            className="form-step-button"
            disabled={index > reached}
            onClick={() => index !== step && onStep(index)}
          >
            <span className="form-step-index">
              {index < step ? <Check /> : index + 1}
            </span>
            <span className="form-step-label">{t(key)}</span>
          </button>
        </li>
      ))}
    </ol>
  );
}
