// What the other server of a saved reverse tunnel needs: the same values the
// form had, with one code that fills the other panel's form. The shared token
// is asked from the server only while this is open.
import { useEffect, useState } from "react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Skeleton } from "@/components/ui/skeleton";
import { api, type Resource } from "@/lib/api";
import { errorMessage } from "@/lib/i18n";
import type { SavedReverse } from "./form/draft";
import { PeerSettings } from "./PeerSettings";

type Secrets = { token: string; key?: string };

export function ReversePeer({ resource }: { resource: Resource }) {
  const [value, setValue] = useState<{
    saved: SavedReverse;
    secrets: Secrets;
  }>();
  const [error, setError] = useState("");
  const { id, control, transport } = resource;
  useEffect(() => {
    const request = new AbortController();
    Promise.all([
      api<SavedReverse>(
        `reverse/settings?id=${encodeURIComponent(id)}`,
        undefined,
        request.signal,
      ),
      api<Secrets>("reverse/peer", { id }, request.signal),
    ])
      .then(([saved, secrets]) => {
        setValue({ saved, secrets });
        setError("");
      })
      .catch((e) => {
        if (!request.signal.aborted) setError(errorMessage(e));
      });
    return () => request.abort();
    // An edit of the link changes what the other end needs.
  }, [id, control, transport]);
  if (error)
    return (
      <Alert>
        <AlertDescription>{error}</AlertDescription>
      </Alert>
    );
  if (!value) return <Skeleton className="h-64 w-full" />;
  const { saved, secrets } = value;
  return (
    <PeerSettings
      draft={{ ...saved.settings, ...secrets, unknown: saved.unknown }}
    />
  );
}
