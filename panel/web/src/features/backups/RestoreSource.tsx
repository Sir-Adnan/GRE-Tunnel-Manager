import { useContext, useState } from "react";
import { FileKey2, HardDrive, Loader2 } from "lucide-react";
import { api } from "@/lib/api";
import { errorMessage, LocaleContext, useT } from "@/lib/i18n";
import { number } from "@/lib/format";
import { stamp } from "@/features/health/format";
import { useLoaded } from "@/features/operations/hooks";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Field,
  FieldDescription,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field";
import {
  NativeSelect,
  NativeSelectOption,
} from "@/components/ui/native-select";
import { FileField, TextField } from "@/components/shared";
import { Segmented } from "@/components/Segmented";
import {
  maxBackupBytes,
  type BackupInput,
  type BackupReview,
} from "./contract";
import type { SnapshotView } from "./Snapshots";

export type RestoreSourceValue = {
  input: Pick<BackupInput, "archive" | "password" | "snapshot">;
  label: string;
};

/** Step 1: an uploaded file with its password, or a snapshot on this server. */
export function RestoreSource({
  initial,
  onOpened,
}: {
  /** A snapshot name picked in the snapshot list. */
  initial: string;
  onOpened: (source: RestoreSourceValue, review: BackupReview) => void;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const { value: saved } = useLoaded<SnapshotView>("snapshots", () => 0, {
    manual: true,
  });
  const snapshots = saved?.snapshots ?? [];
  const [from, setFrom] = useState<"file" | "server">(
    initial ? "server" : "file",
  );
  const [archive, setArchive] = useState("");
  const [filename, setFilename] = useState("");
  const [password, setPassword] = useState("");
  const [chosen, setChosen] = useState(initial);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const snapshot = chosen || snapshots[0]?.name || "";
  const local = from === "server" && snapshots.length > 0;

  const chooseFile = async (file: File) => {
    setArchive("");
    setFilename("");
    setError("");
    if (file.size > maxBackupBytes) {
      setError(t("backupFileLarge"));
      return;
    }
    setBusy(true);
    try {
      const content = await file.text();
      JSON.parse(content);
      setArchive(content);
      setFilename(file.name);
    } catch {
      setError(t("backupInvalidFile"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form
      className="flex flex-col gap-5"
      onSubmit={async (event) => {
        event.preventDefault();
        setBusy(true);
        setError("");
        const input = local ? { snapshot } : { archive, password };
        try {
          const review = await api<BackupReview>("backups/review", {
            ...input,
            include_traffic: true,
          });
          const at = snapshots.find((item) => item.name === snapshot)?.created;
          onOpened(
            {
              input,
              label: local
                ? stamp(at || snapshot, locale, saved?.timezone)
                : filename,
            },
            review,
          );
        } catch (e) {
          setError(errorMessage(e));
        } finally {
          setBusy(false);
        }
      }}
    >
      <div className="flex items-start gap-3">
        <FileKey2
          className="mt-1 size-5 shrink-0 text-primary-text"
          aria-hidden
        />
        <div className="flex flex-col gap-1">
          <h2 className="text-sub font-medium">{t("backupRestore")}</h2>
          <p className="max-w-prose text-body text-muted-foreground">
            {t("backupRestoreHelp")}
          </p>
        </div>
      </div>
      {snapshots.length > 0 && (
        <Segmented
          label={t("restoreFrom")}
          value={from}
          onChange={(value) => setFrom(value as "file" | "server")}
          options={[
            { value: "file", label: t("restoreFromFile"), icon: <FileKey2 /> },
            {
              value: "server",
              label: t("restoreFromServer"),
              icon: <HardDrive />,
            },
          ]}
        />
      )}
      {local ? (
        <Field>
          <FieldLabel htmlFor="recovery-snapshot">{t("snapList")}</FieldLabel>
          <NativeSelect
            id="recovery-snapshot"
            value={snapshot}
            disabled={busy}
            onChange={(event) => setChosen(event.target.value)}
          >
            {snapshots.map((item) => (
              <NativeSelectOption key={item.name} value={item.name}>
                {stamp(item.created || item.name, locale, saved?.timezone)}
              </NativeSelectOption>
            ))}
          </NativeSelect>
          <FieldDescription>
            {t("restoreSnapshotHelp").replace(
              "{n}",
              number(snapshots.length, locale),
            )}
          </FieldDescription>
        </Field>
      ) : (
        <FieldGroup columns>
          <FileField
            id="recovery-file"
            label={t("backupFile")}
            accept=".gtm-backup,application/json"
            disabled={busy}
            required
            fileName={filename}
            onFile={(file) => void chooseFile(file)}
          />
          <TextField
            id="recovery-password"
            label={t("backupPassword")}
            type="password"
            autoComplete="off"
            required
            minLength={8}
            maxLength={256}
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            disabled={busy}
          />
        </FieldGroup>
      )}
      {error && (
        <Alert variant="destructive" role="alert">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      <div className="flex justify-end">
        <Button type="submit" disabled={busy || (!local && !archive)}>
          {busy ? (
            <Loader2 data-icon="inline-start" className="animate-spin" />
          ) : (
            <FileKey2 data-icon="inline-start" />
          )}
          {t("backupInspect")}
        </Button>
      </div>
    </form>
  );
}
