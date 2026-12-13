// The form's footer: the connection in one line and its buttons. A saved
// connection can be saved from every step, so one small change is one click.
import { useContext } from "react";
import {
  ArrowLeft,
  ArrowRight,
  Check,
  FlaskConical,
  Loader2,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DialogFooter } from "@/components/ui/dialog";
import type { Connection } from "@/lib/api";
import { number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";

export function FormFooter({
  value,
  step,
  next,
  saveNow,
  installed,
  busy,
  testing,
  onTest,
  onNext,
  onBack,
}: {
  value: Connection;
  step: number;
  /** The next step's message key; undefined on the last one. */
  next?: string;
  /** Saving is offered before the last step too. */
  saveNow: boolean;
  installed: boolean;
  busy: boolean;
  testing: boolean;
  onTest: () => void;
  onNext: () => void;
  /** The step before, or out of the form on the first one. */
  onBack: () => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const forward = (
    <ArrowRight data-icon="inline-end" className="rtl:rotate-180" />
  );
  return (
    <DialogFooter layout="summary" className="connection-editor-footer">
      <div className="min-w-0 flex-1 text-xs text-muted-foreground">
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="outline">{value.protocol.toUpperCase()}</Badge>
          {value.ports ? (
            <bdi className="truncate font-mono" dir="ltr">
              {value.ports}
            </bdi>
          ) : (
            <span>{t("routeNoPorts")}</span>
          )}
          <ArrowRight className="size-3 rtl:rotate-180" />
          <span>
            {t("destinationsCount").replace(
              "{n}",
              number(value.targets.length, locale),
            )}
          </span>
        </div>
        <p className="mt-1">
          {t(value.enabled ? "willStart" : "willSaveDisabled")}
        </p>
      </div>
      <div className="connection-editor-actions">
        {!next && (
          <Button variant="outline" disabled={busy || testing} onClick={onTest}>
            {testing ? (
              <Loader2 data-icon="inline-start" className="animate-spin" />
            ) : (
              <FlaskConical data-icon="inline-start" />
            )}
            <span className="max-sm:hidden">{t("preTest")}</span>
            <span className="sm:hidden">{t("preTestShort")}</span>
          </Button>
        )}
        <Button variant="outline" disabled={busy} onClick={onBack}>
          {step > 0 && (
            <ArrowLeft data-icon="inline-start" className="rtl:rotate-180" />
          )}
          {t(step ? "back" : "cancel")}
        </Button>
        {next && saveNow && (
          <Button variant="outline" disabled={busy} onClick={onNext}>
            {t("next")}
            {forward}
          </Button>
        )}
        <Button
          type="submit"
          form="connection-form"
          disabled={busy || !installed}
        >
          {next && !saveNow ? (
            <>
              {t("nextStep").replace("{step}", t(next))}
              {forward}
            </>
          ) : (
            <>
              <Check data-icon="inline-start" />
              {t(busy ? "working" : "save")}
            </>
          )}
        </Button>
      </div>
    </DialogFooter>
  );
}
