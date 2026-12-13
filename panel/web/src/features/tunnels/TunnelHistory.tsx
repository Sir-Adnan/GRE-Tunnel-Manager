// Tunnels as they were before each change, newest first; one press and a
// confirmation puts one back. Both tunnel pages use it with their own points.
import { useContext, useState } from "react";
import { RotateCcw } from "lucide-react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Skeleton } from "@/components/ui/skeleton";
import { stamp } from "@/features/health/format";
import { LocaleContext, errorMessage, useT } from "@/lib/i18n";

export type TunnelPoint = {
  point: string;
  time: string;
  action: "update" | "delete" | "readdress" | "restore";
  /** Compared with the tunnel now. */
  current: "same" | "changed" | "absent";
  name: string;
  /** Its settings in one line, read left to right. */
  summary: string;
};

export function TunnelHistory({
  points,
  error: loadError,
  restore,
  onClose,
}: {
  /** undefined while loading. */
  points?: TunnelPoint[];
  error: string;
  restore: (point: string) => Promise<void>;
  onClose: () => void;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const [confirm, setConfirm] = useState<TunnelPoint>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const at = (p: TunnelPoint) => stamp(p.time, locale, undefined, false);

  async function put(point: TunnelPoint) {
    setBusy(true);
    setError("");
    try {
      await restore(point.point);
      setConfirm(undefined);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent closeLabel={t("close")} className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{t("greHistory")}</DialogTitle>
          <DialogDescription>{t("greHistoryHelp")}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          {(error || loadError) && (
            <Alert>
              <AlertDescription>{error || loadError}</AlertDescription>
            </Alert>
          )}
          {!points && !loadError && <Skeleton className="h-24" />}
          {points?.length === 0 && (
            <p className="text-sm text-muted-foreground">
              {t("greHistoryEmpty")}
            </p>
          )}
          {points && points.length > 0 && (
            <ul className="gre-points">
              {points.map((p) => (
                <li key={p.point}>
                  <div className="flex min-w-0 flex-1 flex-col gap-1">
                    <span className="flex flex-wrap items-center gap-2">
                      <strong className="text-sm">
                        <bdi>{p.name}</bdi>
                      </strong>
                      <Badge variant="secondary">
                        {t(`greAction_${p.action}`)}
                      </Badge>
                      <span className="text-xs text-muted-foreground">
                        {t(`greCurrent_${p.current}`)}
                      </span>
                    </span>
                    <code
                      dir="ltr"
                      className="ltr-value text-xs text-muted-foreground [overflow-wrap:anywhere]"
                    >
                      {p.summary}
                    </code>
                    <time
                      className="text-xs text-muted-foreground"
                      dateTime={p.time}
                    >
                      {at(p)}
                    </time>
                  </div>
                  {p.current !== "same" && (
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={busy}
                      onClick={() => setConfirm(p)}
                    >
                      <RotateCcw data-icon="inline-start" />
                      {t("greRestore")}
                    </Button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </DialogBody>
        {confirm && (
          <DialogFooter className="gre-confirm">
            <p className="text-sm" role="alert">
              {t("tunnelRestoreConfirm")
                .replace("{name}", confirm.name)
                .replace("{time}", at(confirm))}
            </p>
            <div className="flex gap-2">
              <Button
                variant="outline"
                disabled={busy}
                onClick={() => setConfirm(undefined)}
              >
                {t("cancel")}
              </Button>
              <Button disabled={busy} onClick={() => void put(confirm)}>
                {busy ? t("working") : t("greRestore")}
              </Button>
            </div>
          </DialogFooter>
        )}
      </DialogContent>
    </Dialog>
  );
}
