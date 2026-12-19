import { useContext, useState } from "react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
  DialogFooter,
} from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { EngineGlyph } from "@/components/shared";
import { LocaleContext, useT } from "@/lib/i18n";
import { engineName, trafficBytes, number } from "@/lib/format";
import type { Component, EngineProfile } from "@/lib/api";
import { EngineUpdates } from "./EngineUpdates";
import { releaseState, type Release, type EngineUse } from "./engine-model";

export function EngineDetails({
  component: c,
  profile,
  links,
  release: r,
  check,
  busy,
  error,
  onClose,
  apply,
}: {
  component: Component;
  profile?: EngineProfile;
  links: EngineUse[];
  release?: Release;
  check: () => void;
  busy: boolean;
  error: string;
  onClose: () => void;
  apply: (row: Release, rollback: boolean) => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const [confirm, setConfirm] = useState<boolean>();
  const state = releaseState(c, r),
    stale = state === "engStale";
  const active = links.filter((l) => l.active).length;
  const units = new Map(r?.units?.map((u) => [u.id, u]));
  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open && !busy) onClose();
      }}
    >
      <DialogContent closeLabel={t("close")} className="sm:max-w-xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <EngineGlyph engine={c.id} />
            <bdi>{engineName(c.id)}</bdi>
            {c.version && <bdi className="engine-version">{c.version}</bdi>}
          </DialogTitle>
          <DialogDescription>
            {state
              ? t(state)
              : t(c.installed ? "engineReady" : "engineAvailable")}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          {confirm !== undefined && r ? (
            <div className="engine-stack">
              <strong>{t(confirm ? "engRollback" : "updateEngine")}</strong>
              <bdi
                dir="ltr"
                className="rounded-lg bg-muted p-3 text-center font-mono text-sm"
              >
                {r.package || r.installed} →{" "}
                {confirm ? r.history?.previous : r.supported}
              </bdi>
              <p>{t(confirm ? "engRestoreConfirm" : "engineUpdateConfirm")}</p>
              <p>
                {t("engAffected")
                  .replace("{n}", String(links.length))
                  .replace("{a}", String(active))}
              </p>
              {c.id === "frp" && <p>{t("engFrpVerify")}</p>}
              {active > 0 && (
                <div className="rounded-lg border px-3 py-2">
                  <strong className="text-xs">{t("engRunning")}</strong>
                  <ul className="mt-2 grid gap-1">
                    {links
                      .filter((link) => link.active)
                      .map((link) => (
                        <li
                          key={link.id}
                          className="flex flex-wrap justify-between gap-x-2"
                        >
                          <bdi>{link.name}</bdi>
                          <bdi dir="ltr" className="font-mono">
                            {link.ports}
                          </bdi>
                        </li>
                      ))}
                  </ul>
                </div>
              )}
            </div>
          ) : (
            <Tabs
              defaultValue={r ? "updates" : "features"}
              dir={locale === "fa" ? "rtl" : "ltr"}
              className="min-w-0"
            >
              <TabsList layout="fill">
                <TabsTrigger value="features">{t("engFeatures")}</TabsTrigger>
                <TabsTrigger value="links">
                  {t("engLinks")} ({links.length})
                </TabsTrigger>
                <TabsTrigger value="updates">{t("engVersions")}</TabsTrigger>
              </TabsList>
              <TabsContent value="features">
                <div className="engine-stack">
                  <p>{t("versionPolicy_" + c.id)}</p>
                  <dl>
                    {c.installed && (
                      <div>
                        <dt>{t("compatibility")}</dt>
                        <dd>{t("compat_" + (c.compatibility || "unknown"))}</dd>
                      </div>
                    )}
                    {profile && (
                      <div>
                        <dt>{t("configValidation")}</dt>
                        <dd>{t("validation_" + profile.validation)}</dd>
                      </div>
                    )}
                    {!stale && r?.native && (
                      <div>
                        <dt>{t("engProbe_" + c.id)}</dt>
                        <dd>
                          {t(
                            r.native === "verified"
                              ? "engVerified"
                              : "engNotVerified",
                          )}
                        </dd>
                      </div>
                    )}
                    {!stale && r?.build && (
                      <div>
                        <dt>{t("engBuild")}</dt>
                        <dd>
                          <bdi>{r.build}</bdi>
                        </dd>
                      </div>
                    )}
                  </dl>
                  <div className="flex flex-wrap gap-2">
                    {profile?.features.map((f) => (
                      <Badge key={f} variant="secondary">
                        {t("feature_" + f)}
                      </Badge>
                    ))}
                  </div>
                  <ul className="list-disc space-y-1 ps-4">
                    {profile?.limitations.map((l) => (
                      <li key={l}>{t("limit_" + l)}</li>
                    ))}
                  </ul>
                  {!r && c.installed && (
                    <Button variant="outline" disabled={busy} onClick={check}>
                      {t("checkEngineUpdates")}
                    </Button>
                  )}
                </div>
              </TabsContent>
              <TabsContent value="links">
                <div className="engine-stack">
                  {links.length === 0 ? (
                    <p>{t("engUnused")}</p>
                  ) : (
                    <p>
                      {t(
                        ["nftables", "iptables"].includes(c.id)
                          ? "engKernel"
                          : "engUsage",
                      )}
                    </p>
                  )}
                  {links.map((l) => {
                    const u = units.get(l.unit);
                    return (
                      <div key={l.id} className="grid gap-1 border-b pb-2">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <strong>
                            <bdi>{l.name}</bdi>
                          </strong>
                          <Badge variant={l.active ? "secondary" : "outline"}>
                            {t(l.active ? "engInUse" : "engInactive")}
                          </Badge>
                        </div>
                        <bdi dir="ltr" className="font-mono">
                          {l.id} · {l.ports}
                        </bdi>
                        {u && !stale && (
                          <bdi dir="ltr">
                            RAM{" "}
                            {u.memory == null
                              ? "—"
                              : trafficBytes(u.memory, locale)}{" "}
                            · CPU{" "}
                            {u.cpu_ns == null
                              ? "—"
                              : number(u.cpu_ns / 1e9, locale, 2) + " s"}{" "}
                            · ↻ {u.restarts ?? "—"}
                          </bdi>
                        )}
                      </div>
                    );
                  })}
                </div>
              </TabsContent>
              <TabsContent value="updates">
                <EngineUpdates
                  release={r}
                  stale={stale}
                  check={check}
                  busy={busy}
                  choose={setConfirm}
                />
              </TabsContent>
            </Tabs>
          )}
          {error && (
            <p className="mt-3 text-sm text-destructive" role="alert">
              {error}
            </p>
          )}
        </DialogBody>
        {confirm !== undefined && r && (
          <DialogFooter>
            <Button
              variant="outline"
              disabled={busy}
              onClick={() => setConfirm(undefined)}
            >
              {t("cancel")}
            </Button>
            <Button disabled={busy || stale} onClick={() => apply(r, confirm)}>
              {t(busy ? "working" : confirm ? "engRollback" : "updateEngine")}
            </Button>
          </DialogFooter>
        )}
      </DialogContent>
    </Dialog>
  );
}
