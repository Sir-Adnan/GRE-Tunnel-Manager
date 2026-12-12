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
import { LocaleContext, errorMessage, useT } from "@/lib/i18n";
import { useLoaded } from "@/features/operations/hooks";
import { stamp } from "@/features/health/format";

export type GrePoint = {
  point: string;
  time: string;
  id: number;
  action: "update" | "delete" | "readdress" | "restore";
  role: string;
  remote: string;
  bind: string;
  mtu?: number;
  inner: string;
  current: "same" | "changed" | "absent";
  name?: string;
};

/** Saved tunnels, newest first, each restorable with one confirmation. */
export function GreHistoryDialog({
  run,
  onClose,
}: {
  run: (request: unknown) => Promise<void>;
  onClose: () => void;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const history = useLoaded<{ points: GrePoint[] }>("gre/history", () => 0);
  const [confirm, setConfirm] = useState<GrePoint>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function restore(point: GrePoint) {
    setBusy(true);
    setError("");
    try {
      await run({ action: "gre-restore", gre_point: point.point });
      setConfirm(undefined);
      await history.reload();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  const points = history.value?.points;
  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent
        closeLabel={t("close")}
        scrollLayout="body"
        className="dialog-shell sm:max-w-2xl"
      >
        <DialogHeader>
          <DialogTitle>{t("greHistory")}</DialogTitle>
          <DialogDescription>{t("greHistoryHelp")}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          {(error || history.error) && (
            <Alert>
              <AlertDescription>{error || history.error}</AlertDescription>
            </Alert>
          )}
          {!points && !history.error && <Skeleton className="h-24" />}
          {points?.length === 0 && (
            <p className="text-sm text-muted-foreground">
              {t("greHistoryEmpty")}
            </p>
          )}
          {points && points.length > 0 && (
            <ul className="gre-points">
              {points.map((p) => (
                <li key={p.point} className="gre-point">
                  <div className="flex min-w-0 flex-col gap-1">
                    <span className="flex flex-wrap items-center gap-2">
                      <strong className="text-sm">
                        <bdi>{p.name || `GRE ${p.id}`}</bdi>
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
                      className="truncate text-xs text-muted-foreground"
                    >
                      {p.bind} → {p.remote} · {p.inner}/30
                      {p.mtu ? ` · MTU ${p.mtu}` : ""}
                    </code>
                    <time
                      className="text-xs text-muted-foreground"
                      dateTime={p.time}
                    >
                      {stamp(p.time, locale, undefined, false)}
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
              {t("greRestoreConfirm")
                .replace("{id}", String(confirm.id))
                .replace(
                  "{time}",
                  stamp(confirm.time, locale, undefined, false),
                )}
            </p>
            <div className="flex gap-2">
              <Button
                variant="outline"
                disabled={busy}
                onClick={() => setConfirm(undefined)}
              >
                {t("cancel")}
              </Button>
              <Button disabled={busy} onClick={() => void restore(confirm)}>
                {busy ? t("working") : t("greRestore")}
              </Button>
            </div>
          </DialogFooter>
        )}
      </DialogContent>
    </Dialog>
  );
}
