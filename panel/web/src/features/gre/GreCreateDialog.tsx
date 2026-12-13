import { useState } from "react";
import { Settings2, Waypoints } from "lucide-react";
import { FormSection } from "@/components/FormSection";
import { TextField } from "@/components/shared";
import { Alert, AlertDescription } from "@/components/ui/alert";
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
import { FieldGroup } from "@/components/ui/field";
import { errorMessage, useT } from "@/lib/i18n";
import type { Inventory } from "@/lib/api";
import { useDiscardChanges } from "@/lib/use-discard-changes";
import { useLoaded } from "@/features/operations/hooks";
import type { HealthView } from "@/features/operations/types";
import { ProtectionFields } from "@/features/connections/ProtectionFields";
import {
  protectionOf,
  type Protection,
} from "@/features/connections/protection";
import { GreLinkFields, GreRoleCards, type GreRole } from "./GreLinkFields";
import { addressValid, freeIds, innerValid, maxMtu } from "./model";
import { DEFAULT_MTU } from "./mtu";
import { MtuSection } from "./MtuSection";

/** One GRE tunnel on this server; the other end is set up on its server. */
export function GreCreateDialog({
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
  const [gre, setGRE] = useState({
    id: freeIds(inventory.resources, 1)[0] ?? 1,
    role: "kharej" as GreRole,
    remote: "",
    bind: local,
    mtu: DEFAULT_MTU,
    inner: "",
  });
  const health = useLoaded<HealthView>("health", () => 0).value;
  const [protect, setProtect] = useState<Protection>(() =>
    protectionOf(undefined),
  );
  const [baseline] = useState(() => JSON.stringify(gre));
  const [busy, setBusy] = useState(false);
  const { requestClose, confirmation } = useDiscardChanges(
    JSON.stringify(gre) !== baseline,
    onClose,
  );
  const [review, setReview] = useState(false);
  const [error, setError] = useState("");
  async function submit() {
    setBusy(true);
    setError("");
    try {
      await run({
        action: "gre-create",
        gre: { ...gre, inner: gre.inner || undefined },
        protect,
      });
      onClose();
    } catch (failure) {
      setError(errorMessage(failure));
    } finally {
      setBusy(false);
    }
  }
  const usable =
    addressValid(gre.bind) && addressValid(gre.remote) && innerValid(gre.inner);
  const summary = {
    id: gre.id,
    role: t(gre.role === "kharej" ? "greRoleKharej" : "greRoleIran"),
    remote: gre.remote,
    bind: gre.bind,
    mtu: gre.mtu,
    greInner: `${gre.inner || `10.0.${gre.id}.0`}/30`,
  };
  return (
    <>
      <Dialog open onOpenChange={(open) => !open && !busy && requestClose()}>
        <DialogContent closeLabel={t("close")} className="sm:max-w-3xl">
          <DialogHeader>
            <DialogTitle>{t("greNewTitle")}</DialogTitle>
            <DialogDescription>{t("greHelp")}</DialogDescription>
          </DialogHeader>
          <DialogBody key={review ? "review" : "form"}>
            {error && (
              <Alert>
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}
            {review ? (
              <div className="review-block">
                <p className="mb-4 text-sm text-muted-foreground">
                  {t("reviewDesc")}
                </p>
                <dl className="review-grid">
                  {Object.entries(summary).map(([key, value]) => (
                    <div key={key} className="contents">
                      <dt>{t(key)}</dt>
                      <dd>
                        <bdi>{String(value)}</bdi>
                      </dd>
                    </div>
                  ))}
                </dl>
                <div className="mt-5">
                  <ProtectionFields
                    settings={health?.settings}
                    value={protect}
                    onChange={setProtect}
                  />
                </div>
              </div>
            ) : (
              <form
                id="gre-form"
                className="form-sections"
                onSubmit={(event) => {
                  event.preventDefault();
                  if (usable) setReview(true);
                }}
              >
                <FormSection
                  icon={<Waypoints />}
                  title={t("greSectionEnds")}
                  description={t("greSectionEndsHelp")}
                >
                  <GreRoleCards
                    id="gre-role"
                    value={gre.role}
                    onChange={(role) => setGRE({ ...gre, role })}
                  />
                  <GreLinkFields
                    id="gre"
                    tunnel={gre.id}
                    role={gre.role}
                    bind={gre.bind}
                    remote={gre.remote}
                    addresses={inventory.host.addresses}
                    onBind={(bind) => setGRE({ ...gre, bind })}
                    onRemote={(remote) => setGRE({ ...gre, remote })}
                  />
                </FormSection>
                <FormSection
                  icon={<Settings2 />}
                  title={t("greSectionInside")}
                  description={t("greSectionInsideHelp")}
                >
                  <FieldGroup columns>
                    <TextField
                      id="gre-id"
                      label={t("tunnelID")}
                      type="number"
                      inputMode="numeric"
                      min={1}
                      max={250}
                      value={gre.id || ""}
                      onChange={(event) =>
                        setGRE({ ...gre, id: Number(event.target.value) })
                      }
                      required
                    />
                    <TextField
                      id="gre-inner"
                      label={t("greInner")}
                      help={t("greInnerHelp")}
                      optional
                      dir="ltr"
                      placeholder={`10.0.${gre.id}.0`}
                      value={gre.inner}
                      error={
                        innerValid(gre.inner) ? undefined : t("greInnerInvalid")
                      }
                      onChange={(event) =>
                        setGRE({ ...gre, inner: event.target.value.trim() })
                      }
                    />
                  </FieldGroup>
                </FormSection>
                <MtuSection
                  description={t("greSectionMtuHelp")}
                  id="gre-mtu"
                  value={gre.mtu}
                  max={maxMtu(gre.remote)}
                  onChange={(mtu) => setGRE({ ...gre, mtu })}
                />
              </form>
            )}
          </DialogBody>
          <DialogFooter>
            <Button
              variant="outline"
              disabled={busy}
              onClick={() => (review ? setReview(false) : requestClose())}
            >
              {t(review ? "back" : "cancel")}
            </Button>
            {review ? (
              <Button onClick={submit} disabled={busy}>
                {t(busy ? "working" : "save")}
              </Button>
            ) : (
              <Button type="submit" form="gre-form">
                {t("review")}
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
      {confirmation}
    </>
  );
}
