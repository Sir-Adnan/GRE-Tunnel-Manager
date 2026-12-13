// Opens the reverse form for a saved tunnel: it reads the saved settings first
// (they hold no token or key) and says why when they cannot be read.
import { useEffect, useState } from "react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Skeleton } from "@/components/ui/skeleton";
import { api, type Inventory, type Resource } from "@/lib/api";
import { errorMessage, useT } from "@/lib/i18n";
import type { SavedReverse } from "./form/draft";
import { ReverseForm } from "./form/ReverseForm";

export function ReverseEditor({
  resource,
  copy,
  ...rest
}: {
  resource: Resource;
  /** Start a new tunnel from it instead of changing it. */
  copy: boolean;
  inventory: Inventory;
  run: (request: unknown) => Promise<void>;
  onClose: () => void;
  onSaved: (id: string, peer: boolean) => void;
}) {
  const t = useT();
  const [saved, setSaved] = useState<SavedReverse>();
  const [error, setError] = useState("");
  useEffect(() => {
    const request = new AbortController();
    api<SavedReverse>(
      `reverse/settings?id=${encodeURIComponent(resource.id)}`,
      undefined,
      request.signal,
    )
      .then(setSaved)
      .catch((e) => {
        if (!request.signal.aborted) setError(errorMessage(e));
      });
    return () => request.abort();
  }, [resource.id]);
  if (saved)
    return (
      <ReverseForm
        {...rest}
        task={
          copy ? { kind: "copy", saved } : { kind: "edit", saved, resource }
        }
      />
    );
  return (
    <Dialog open onOpenChange={(open) => !open && rest.onClose()}>
      <DialogContent
        closeLabel={t("close")}
        className="dialog-steady sm:max-w-3xl"
      >
        <DialogHeader>
          <DialogTitle>
            {t(copy ? "reverseCopyTitle" : "greEdit")} ·{" "}
            <bdi>{resource.name}</bdi>
          </DialogTitle>
          <DialogDescription>
            {t(error ? "reverseReadFailed" : "loading")}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          {error ? (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : (
            <>
              <Skeleton className="h-40 w-full" />
              <Skeleton className="h-56 w-full" />
            </>
          )}
        </DialogBody>
      </DialogContent>
    </Dialog>
  );
}
