// What the form has to say above its fields: a problem, the fields to fix, a
// failed save with its explanation, and an engine that is not installed.
import { useCallback, useContext } from "react";
import { ErrorExplain } from "@/components/ErrorExplain";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import type { FieldProblem } from "./use-form-errors";

export function FormMessages({
  error,
  failure,
  summary,
  installed,
  onField,
  onClose,
}: {
  error: string;
  /** The server's answer to a failed save. */
  failure: string;
  summary: FieldProblem[];
  installed: boolean;
  onField: (id: string) => void;
  onClose: () => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  // A failed save shows at the top of the step: bring it into view once.
  const reveal = useCallback(
    (node: HTMLDivElement | null) => node?.scrollIntoView({ block: "nearest" }),
    [],
  );
  return (
    <>
      {error && (
        <Alert variant="destructive" role="alert" className="mb-4">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {summary.length > 0 && (
        <div className="error-summary mb-4" role="alert">
          <p className="font-medium text-destructive">
            {t("fieldsToFix").replace("{n}", number(summary.length, locale))}
          </p>
          <ul>
            {summary.map((item) => (
              <li key={item.id}>
                <button type="button" onClick={() => onField(item.id)}>
                  {item.name}
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}
      {failure && (
        <div
          ref={reveal}
          className="mb-4 rounded-xl border border-destructive/40 p-4"
        >
          <ErrorExplain error={failure} onNavigate={onClose} />
        </div>
      )}
      {!installed && (
        <Alert className="mb-4">
          <AlertDescription>{t("needsInstall")}</AlertDescription>
        </Alert>
      )}
    </>
  );
}
