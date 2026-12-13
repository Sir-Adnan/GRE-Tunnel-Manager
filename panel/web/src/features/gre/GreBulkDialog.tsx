import { useMemo, useState } from "react";
import { ListPlus, Server } from "lucide-react";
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
import { Alert, AlertDescription } from "@/components/ui/alert";
import { FieldGroup } from "@/components/ui/field";
import { FormSection } from "@/components/FormSection";
import { TextField } from "@/components/shared";
import { errorMessage, useT } from "@/lib/i18n";
import type { Inventory } from "@/lib/api";
import {
  GRE_BATCH_MAX,
  addressValid,
  freeIds,
  maxMtu,
  parseRemotes,
} from "./model";
import { GreRoleCards, LocalAddressField, type GreRole } from "./GreLinkFields";
import { DEFAULT_MTU } from "./mtu";
import { MtuSection } from "./MtuSection";

/**
 * Creates one tunnel per listed server in a single operation: this server's
 * IP, role and MTU are shared, IDs are the next free ones.
 */
export function GreBulkDialog({
  inventory,
  run,
  onClose,
}: {
  inventory: Inventory;
  run: (request: unknown) => Promise<void>;
  onClose: () => void;
}) {
  const t = useT();
  const local = inventory.host.addresses.find((ip) => !ip.includes(":")) || "";
  const [text, setText] = useState("");
  const [role, setRole] = useState<GreRole>("iran");
  const [bind, setBind] = useState(local);
  const [mtu, setMtu] = useState(DEFAULT_MTU);
  const [start, setStart] = useState(
    () => freeIds(inventory.resources, 1)[0] ?? 1,
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const remotes = useMemo(() => parseRemotes(text), [text]);
  const ids = useMemo(
    () => freeIds(inventory.resources, remotes.length, start),
    [inventory.resources, remotes.length, start],
  );
  const limit = Math.min(...remotes.map(maxMtu), maxMtu(bind));

  const problem = (() => {
    if (remotes.length > GRE_BATCH_MAX) return t("greBulkTooMany");
    const bad = remotes.find((ip) => !addressValid(ip));
    if (bad || (bind && !addressValid(bind))) return t("greAddressInvalid");
    const twice = remotes.find((ip, i) => remotes.indexOf(ip) !== i);
    if (twice) return t("greBulkDuplicate").replace("{ip}", twice);
    if (ids.length < remotes.length) return t("greBulkNoIds");
    if (mtu < 1280 || mtu > limit)
      return t("greMtuRange").replace("{max}", String(limit));
    return "";
  })();

  async function create() {
    setBusy(true);
    setError("");
    try {
      await run({
        action: "gre-create-many",
        gres: remotes.map((remote, i) => ({
          id: ids[i],
          role,
          remote,
          bind,
          mtu,
        })),
      });
      onClose();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent closeLabel={t("close")} className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>{t("greBulkTitle")}</DialogTitle>
          <DialogDescription>{t("greBulkHelp")}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          {error && (
            <Alert>
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          <form
            id="gre-bulk"
            className="form-sections"
            onSubmit={(e) => {
              e.preventDefault();
              if (!problem && remotes.length) void create();
            }}
          >
            <FormSection
              icon={<ListPlus />}
              title={t("greBulkRemotes")}
              description={t("greBulkRemotesHelp")}
            >
              <textarea
                id="gre-bulk-remotes"
                aria-label={t("greBulkRemotes")}
                dir="ltr"
                rows={5}
                spellCheck={false}
                className="dns-textarea"
                value={text}
                placeholder={"185.71.219.118\n78.135.77.126"}
                aria-invalid={Boolean(problem)}
                onChange={(e) => setText(e.target.value)}
              />
              {problem && remotes.length > 0 && (
                <p role="alert" className="text-sm text-destructive">
                  {problem}
                </p>
              )}
            </FormSection>
            <FormSection
              icon={<Server />}
              title={t("hubThisServer")}
              description={t("greBulkHereHelp")}
            >
              <GreRoleCards
                id="gre-bulk-role"
                value={role}
                onChange={setRole}
              />
              <FieldGroup columns>
                <LocalAddressField
                  id="gre-bulk-bind"
                  value={bind}
                  addresses={inventory.host.addresses}
                  disabled={busy}
                  onChange={setBind}
                />
                <TextField
                  id="gre-bulk-start"
                  label={t("greBulkStart")}
                  type="number"
                  inputMode="numeric"
                  min={1}
                  max={250}
                  value={start || ""}
                  required
                  onChange={(event) => setStart(Number(event.target.value))}
                />
              </FieldGroup>
            </FormSection>
            <MtuSection
              description={t("greSectionMtuHelp")}
              id="gre-bulk-mtu"
              value={mtu}
              max={limit}
              disabled={busy}
              onChange={setMtu}
            />
            {remotes.length > 0 && !problem && (
              <section
                aria-label={t("greBulkPreview")}
                className="flex flex-col gap-2"
              >
                <h3 className="text-sm font-medium">{t("greBulkPreview")}</h3>
                <ul className="gre-bulk-list">
                  {remotes.map((remote, i) => (
                    <li key={remote}>
                      <span className="tabular-nums">GRE {ids[i]}</span>
                      <code dir="ltr">
                        {bind} → {remote}
                      </code>
                    </li>
                  ))}
                </ul>
              </section>
            )}
          </form>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={onClose}>
            {t("cancel")}
          </Button>
          <Button
            type="submit"
            form="gre-bulk"
            disabled={busy || Boolean(problem) || remotes.length === 0}
          >
            {busy
              ? t("working")
              : t("greBulkCreate").replace("{n}", String(remotes.length))}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
