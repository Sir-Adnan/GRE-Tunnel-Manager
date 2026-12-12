import { useContext, useState, type ReactNode } from "react";
import {
  ArrowRight,
  BellRing,
  DownloadCloud,
  FileKey2,
  History,
  Loader2,
  Power,
  RotateCcw,
  Server,
} from "lucide-react";
import { api, type Inventory } from "@/lib/api";
import { errorMessage, LocaleContext, useT } from "@/lib/i18n";
import { engineName, number } from "@/lib/format";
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
import { Switch } from "@/components/ui/switch";
import { MigrationFields } from "./MigrationFields";
import {
  migrationValues,
  proposedValues,
  unresolved,
  type BackupInput,
  type BackupItem,
  type BackupReview,
} from "./contract";
import type { RestoreSourceValue } from "./RestoreSource";

/** One switch with its icon, name and consequence. */
function Option({
  id,
  icon,
  title,
  help,
  checked,
  disabled,
  onChange,
}: {
  id: string;
  icon: ReactNode;
  title: string;
  help: string;
  checked: boolean;
  disabled: boolean;
  onChange: (next: boolean) => void;
}) {
  return (
    <label
      htmlFor={id}
      className="restore-option"
      data-on={checked || undefined}
    >
      <span className="restore-option-icon" aria-hidden>
        {icon}
      </span>
      <span className="flex min-w-0 flex-1 flex-col">
        <span className="text-body font-medium">{title}</span>
        <span id={`${id}-help`} className="text-caption text-muted-foreground">
          {help}
        </span>
      </span>
      <Switch
        id={id}
        checked={checked}
        disabled={disabled}
        aria-label={title}
        aria-describedby={`${id}-help`}
        onCheckedChange={onChange}
      />
    </label>
  );
}

const kinds: BackupItem["kind"][] = ["gre", "reverse", "forward"];

/** Step 2: what the backup holds, what must change here, and one button. */
export function RestoreReview({
  source,
  opened,
  inventory,
  onStart,
  onBack,
}: {
  source: RestoreSourceValue;
  opened: BackupReview;
  inventory: Inventory;
  onStart: (input: BackupInput) => void;
  onBack: () => void;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const [review, setReview] = useState(opened);
  const [addresses, setAddresses] = useState<Record<string, string>>(() =>
    proposedValues(opened.local),
  );
  const [interfaces, setInterfaces] = useState<Record<string, string>>(() =>
    proposedValues(opened.local_interfaces),
  );
  const [activate, setActivate] = useState(true);
  const [traffic, setTraffic] = useState(opened.traffic);
  const [settings, setSettings] = useState(opened.settings);
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const input = (revision?: string): BackupInput => ({
    ...source.input,
    include_traffic: traffic,
    include_settings: settings,
    activate,
    addresses: migrationValues(addresses),
    interfaces: migrationValues(interfaces),
    revision,
  });
  // Traffic blockers disappear with the traffic records.
  const blockers = review.blockers.filter(
    (key) => traffic || !key.startsWith("recoveryTraffic"),
  );
  const on = review.items.filter((item) => item.on).length;
  const missing = [
    ...unresolved(review.local, addresses),
    ...unresolved(review.local_interfaces, interfaces),
  ];
  const check = async () => {
    setBusy(true);
    setError("");
    try {
      const next = await api<BackupReview>("backups/review", input());
      setReview(next);
      if (next.blockers.length === 0) setConfirm(true);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  const replaced = Object.entries({
    ...migrationValues(addresses),
    ...migrationValues(interfaces),
  });
  return (
    <div className="flex flex-col gap-6">
      <div className="restore-route">
        <div className="restore-end">
          <span className="restore-end-icon" aria-hidden>
            <FileKey2 />
          </span>
          <div className="min-w-0">
            <p className="text-caption text-muted-foreground">
              {t("backupSource")}
            </p>
            <p className="truncate font-medium">
              <bdi>{review.host}</bdi>
            </p>
            <p className="text-caption text-muted-foreground">
              {new Intl.DateTimeFormat(
                locale === "fa" ? "fa-IR-u-nu-latn" : "en-US",
                { dateStyle: "medium", timeStyle: "short" },
              ).format(new Date(review.created))}
              {" · "}
              <bdi>v{review.version}</bdi>
            </p>
          </div>
        </div>
        <span className="restore-wire" aria-hidden>
          <ArrowRight />
        </span>
        <div className="restore-end">
          <span className="restore-end-icon" data-target aria-hidden>
            <Server />
          </span>
          <div className="min-w-0">
            <p className="text-caption text-muted-foreground">
              {t("backupDestination")}
            </p>
            <p className="truncate font-medium">
              <bdi>{inventory.host.hostname}</bdi>
            </p>
            <p className="text-caption text-muted-foreground">
              {t("hubThisServer")}
            </p>
          </div>
        </div>
      </div>
      <div className="flex min-w-0 flex-wrap items-center justify-between gap-2">
        <span className="min-w-0 truncate text-caption text-muted-foreground">
          <bdi>{source.label}</bdi>
        </span>
        <Button size="sm" variant="ghost" disabled={busy} onClick={onBack}>
          <RotateCcw data-icon="inline-start" />
          {t("backupChooseAnother")}
        </Button>
      </div>
      {blockers.map((key) => (
        <Alert variant="destructive" key={key}>
          <AlertDescription>{t(key)}</AlertDescription>
        </Alert>
      ))}
      <MigrationFields
        review={review}
        addresses={addresses}
        interfaces={interfaces}
        disabled={busy}
        onAddressChange={(from, to) =>
          setAddresses({ ...addresses, [from]: to })
        }
        onInterfaceChange={(from, to) =>
          setInterfaces({ ...interfaces, [from]: to })
        }
      />
      <section className="flex flex-col gap-3" aria-label={t("backupContents")}>
        <h3 className="text-body font-medium">
          {t("backupContents")} <bdi>({review.items.length})</bdi>
        </h3>
        <div className="flex flex-col gap-2">
          {kinds.map((kind) => {
            const items = review.items.filter((item) => item.kind === kind);
            if (!items.length) return null;
            return (
              <details key={kind} className="restore-more">
                <summary>
                  {t(`restoreStage_${kind}`)} <bdi>({items.length})</bdi>
                </summary>
                <ul className="restore-items">
                  {items.map((item) => (
                    <li key={item.id}>
                      <span className="flex min-w-0 flex-col items-start">
                        <span className="bidi-name max-w-full truncate text-body">
                          {item.name}
                        </span>
                        <code className="ltr-value break-all text-caption text-muted-foreground">
                          {item.summary}
                        </code>
                      </span>
                      <span className="flex shrink-0 flex-wrap items-center justify-end gap-1.5">
                        {!item.on && (
                          <Badge variant="outline">{t("restoreWasOff")}</Badge>
                        )}
                        <Badge variant="secondary">
                          <bdi>{engineName(item.engine)}</bdi>
                        </Badge>
                      </span>
                    </li>
                  ))}
                </ul>
              </details>
            );
          })}
        </div>
        {Boolean(review.dns_policies) && (
          <p className="text-caption text-muted-foreground">
            {t("backupDNSPolicies").replace(
              "{n}",
              number(review.dns_policies!, locale),
            )}
          </p>
        )}
      </section>
      <section className="flex flex-col gap-2" aria-label={t("restoreOptions")}>
        <Option
          id="restore-activate"
          icon={<Power />}
          title={t("restoreActivate")}
          help={t("restoreActivateHelp").replace("{n}", number(on, locale))}
          checked={activate}
          disabled={busy}
          onChange={setActivate}
        />
        {opened.settings && (
          <Option
            id="restore-settings"
            icon={<BellRing />}
            title={t("restoreSettings")}
            help={t("restoreSettingsHelp")}
            checked={settings}
            disabled={busy}
            onChange={setSettings}
          />
        )}
        {opened.traffic && (
          <Option
            id="restore-traffic"
            icon={<History />}
            title={t("backupIncludeTraffic")}
            help={t("restoreTrafficHelp")}
            checked={traffic}
            disabled={busy}
            onChange={setTraffic}
          />
        )}
      </section>
      {review.engines.length > 0 && (
        <p className="restore-note">
          <DownloadCloud aria-hidden />
          <span>
            {t(activate ? "restoreEnginesInstall" : "restoreEnginesLater")}{" "}
            <bdi>{review.engines.map(engineName).join(", ")}</bdi>
          </span>
        </p>
      )}
      {review.certificates.length > 0 && (
        <Alert>
          <AlertDescription>
            <p>{t("backupCertificates")}</p>
            {review.certificates.map((path) => (
              <code key={path} className="ltr-value break-all text-caption">
                {path}
              </code>
            ))}
          </AlertDescription>
        </Alert>
      )}
      {missing.length > 0 && (
        <Alert>
          <AlertDescription>
            {t("restoreMissing")} <bdi>{missing.join(", ")}</bdi>
          </AlertDescription>
        </Alert>
      )}
      {error && (
        <Alert variant="destructive" role="alert">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      <div className="flex justify-end border-t pt-4">
        <Button
          className="w-full sm:w-auto"
          disabled={busy || blockers.length > 0}
          onClick={() => void check()}
        >
          {busy ? (
            <Loader2 className="animate-spin" data-icon="inline-start" />
          ) : activate ? (
            <Power data-icon="inline-start" />
          ) : (
            <RotateCcw data-icon="inline-start" />
          )}
          {t(activate ? "restoreStart" : "backupRestoreAction")}
        </Button>
      </div>
      <Dialog open={confirm} onOpenChange={setConfirm}>
        <DialogContent closeLabel={t("close")}>
          <DialogHeader>
            <DialogTitle>{t("backupConfirmRestore")}</DialogTitle>
            <DialogDescription>
              {t(activate ? "restoreConfirmOn" : "backupConfirmHelp")}
            </DialogDescription>
          </DialogHeader>
          <DialogBody>
            <dl className="restore-facts">
              <div>
                <dt>{t("backupDestination")}</dt>
                <dd>
                  <bdi>{inventory.host.hostname}</bdi>
                </dd>
              </div>
              <div>
                <dt>{t("backupContents")}</dt>
                <dd>{number(review.items.length, locale)}</dd>
              </div>
              {replaced.map(([from, to]) => (
                <div key={from}>
                  <dt>{t("restoreReplaces")}</dt>
                  <dd>
                    <code className="ltr-value break-all">
                      {from} → {to}
                    </code>
                  </dd>
                </div>
              ))}
            </dl>
          </DialogBody>
          <DialogFooter>
            <Button variant="outline" onClick={() => setConfirm(false)}>
              {t("cancel")}
            </Button>
            <Button
              onClick={() => {
                setConfirm(false);
                onStart(input(review.revision));
              }}
            >
              {t(activate ? "restoreStart" : "backupRestoreAction")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
