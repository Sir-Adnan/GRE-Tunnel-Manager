import { ShieldAlert, ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useT } from "@/lib/i18n";

/**
 * The browser connection to this panel, shown on demand (the server menu),
 * never as a standing banner on every page. On HTTP it offers the way to
 * HTTPS; the warning itself appears where it matters: sign-in, Settings →
 * Security, and dialogs that show a secret.
 */
export function AccessStatus({ onSetup }: { onSetup?: () => void }) {
  const t = useT();
  const encrypted = location.protocol === "https:";
  const Icon = encrypted ? ShieldCheck : ShieldAlert;
  return (
    <div
      className="access-status"
      data-secure={encrypted || undefined}
      role="group"
      aria-label={t("accessSecurity")}
    >
      <Icon className="access-status-icon" aria-hidden />
      <div className="min-w-0 flex-1">
        <p className="access-status-title">
          {t(encrypted ? "accessHttps" : "accessHttp")}
        </p>
        <p className="access-status-help">
          {t(encrypted ? "secure" : "accessHttpHelp")}
        </p>
        {!encrypted && onSetup && (
          <Button
            variant="link"
            size="sm"
            className="h-auto p-0 text-xs"
            onClick={onSetup}
          >
            {t("accessSetup")}
          </Button>
        )}
      </div>
    </div>
  );
}
