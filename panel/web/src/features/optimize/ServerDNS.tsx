// Optimization → DNS: the resolvers this server itself uses. A suggestion for
// the server's role (Iran or abroad), presets (international and Iranian) or
// manual servers, a backup provider, encrypted DNS (DNS-over-TLS), a speed and
// answer check from the server, apply that survives reboots, and restore.
import { useContext, useMemo, useState } from "react";
import {
  CheckCircle2,
  Gauge,
  Globe2,
  Loader2,
  Lock,
  RotateCcw,
  ServerCog,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Zap,
} from "lucide-react";
import type { CSSProperties, ReactNode } from "react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  NativeSelect,
  NativeSelectOption,
} from "@/components/ui/native-select";
import { Switch } from "@/components/ui/switch";
import { HelpTip } from "@/components/help";
import { PageTitle } from "@/components/shared";
import { Segmented } from "@/components/Segmented";
import { Confirm, type ConfirmRequest } from "@/features/maintenance/Confirm";
import { api, type Resource } from "@/lib/api";
import { errorMessage, LocaleContext, useT } from "@/lib/i18n";
import { number } from "@/lib/format";
import { useLoaded } from "@/features/operations/hooks";
import {
  planServers,
  serverRole,
  suggestDNS,
  tlsName,
  trustworthy,
  type DNSPreset,
  type DNSProbe,
  type EncryptedDNS,
  type ServerRole,
} from "./dns-plan";

type ServerDNSView = {
  mode: "resolved" | "file" | "resolvconf" | "networkmanager" | "unknown";
  managed: boolean;
  current: string[];
  upstream: string[];
  active?: string[];
  servers: string[];
  original: string[];
  tls?: EncryptedDNS;
  presets: DNSPreset[];
};

const ipv4 =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const hostname = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*$/;
// An address, optionally with its DNS-over-TLS certificate name (ADDRESS#NAME).
const usable = (entry: string) => {
  const [s, name, extra] = entry.split("#");
  if (extra !== undefined || (name !== undefined && !hostname.test(name)))
    return false;
  return (
    (ipv4.test(s) && !/^(0|127)\./.test(s)) ||
    (/^[0-9a-f:]+$/i.test(s) && s.includes(":") && !/^(::1?|fe[89ab])/i.test(s))
  );
};

function Latency({ probe }: { probe?: DNSProbe }) {
  const t = useT(),
    locale = useContext(LocaleContext);
  if (!probe)
    return <span className="dns-latency text-muted-foreground">—</span>;
  if (!probe.ok)
    return (
      <span className="dns-latency" data-state="bad">
        {t("dnsTestFailed")}
      </span>
    );
  const state = probe.rtt_ms < 40 ? "good" : probe.rtt_ms < 120 ? "ok" : "slow";
  return (
    <span className="dns-latency" data-state={state}>
      <span
        className="dns-latency-bar"
        style={
          {
            "--fill": `${Math.max(8, Math.min(100, (probe.rtt_ms / 200) * 100))}%`,
          } as CSSProperties
        }
        aria-hidden
      />
      <bdi>
        {t("msValue").replace("{n}", number(Math.round(probe.rtt_ms), locale))}
      </bdi>
      {probe.ok < probe.tried && (
        <span className="text-muted-foreground">
          {" "}
          · {probe.ok}/{probe.tried}
        </span>
      )}
    </span>
  );
}

/** Whether a resolver's answers were checked and can be trusted. */
function AnswerCheck({ probe }: { probe?: DNSProbe }) {
  const t = useT();
  if (!probe?.ok || !probe.check) return null;
  if (probe.check === "ok")
    return (
      <Badge variant="outline" className="gap-1">
        <ShieldCheck className="size-3 text-success-text" aria-hidden />
        {t("dnsCheckOk")}
      </Badge>
    );
  return (
    <Badge variant="destructive" className="gap-1">
      <ShieldAlert className="size-3" aria-hidden />
      {t(probe.check === "wrong" ? "dnsCheckWrong" : "dnsCheckNx")}
    </Badge>
  );
}

/** The role-based suggestion: tests from the server, then selects below. */
function Suggestion({
  role,
  detected,
  onRole,
  testing,
  onSuggest,
  outcome,
}: {
  role?: ServerRole;
  detected?: ServerRole;
  onRole: (role: ServerRole) => void;
  testing: boolean;
  onSuggest: () => void;
  outcome?: { ok: boolean; text: string };
}) {
  const t = useT();
  return (
    <section className="dns-suggest" aria-labelledby="dns-suggest-title">
      <div className="dns-suggest-head">
        <h3 id="dns-suggest-title" className="dns-suggest-title">
          <Sparkles className="size-4" aria-hidden />
          {t("dnsSuggestTitle")}
        </h3>
        <Segmented
          label={t("dnsRoleLabel")}
          value={role ?? ""}
          onChange={(v) => onRole(v as ServerRole)}
          options={[
            { value: "iran", label: t("dnsRoleIran") },
            { value: "abroad", label: t("dnsRoleAbroad") },
          ]}
        />
      </div>
      <p className="text-xs text-muted-foreground">
        {role
          ? t(role === "iran" ? "dnsSuggestIran" : "dnsSuggestAbroad")
          : t("dnsRoleUnknown")}
        {role && role === detected && <> {t("dnsRoleDetected")}</>}
      </p>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <Button
          size="sm"
          variant="secondary"
          disabled={!role || testing}
          onClick={onSuggest}
        >
          {testing ? (
            <Loader2 data-icon="inline-start" className="animate-spin" />
          ) : (
            <Sparkles data-icon="inline-start" />
          )}
          {t(testing ? "dnsTesting" : "dnsSuggestRun")}
        </Button>
        <p
          role="status"
          className={
            outcome && !outcome.ok
              ? "text-xs text-destructive"
              : "text-xs text-muted-foreground"
          }
        >
          {outcome?.text}
        </p>
      </div>
    </section>
  );
}

export function ServerDNS({
  run,
  tabs,
  resources,
}: {
  run: (request: unknown) => Promise<void>;
  tabs: ReactNode;
  resources: Resource[];
}) {
  const t = useT();
  const {
    value: view,
    error,
    reload,
  } = useLoaded<ServerDNSView>("dns", () => 0);
  const detected = useMemo(() => serverRole(resources), [resources]);
  const [role, setRole] = useState<ServerRole | undefined>(detected);
  const [group, setGroup] = useState<"global" | "iran" | "manual">("global");
  const [choice, setChoice] = useState<string>();
  const [backupId, setBackupId] = useState("");
  const [ipv6, setIPv6] = useState(false);
  const [tls, setTLS] = useState<EncryptedDNS>("off");
  const [manual, setManual] = useState("");
  const [probes, setProbes] = useState<Record<string, DNSProbe>>({});
  const [testing, setTesting] = useState(false);
  const [testError, setTestError] = useState("");
  const [outcome, setOutcome] = useState<{ ok: boolean; text: string }>();
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState<ConfirmRequest>();
  const presets = useMemo(() => view?.presets ?? [], [view]);
  const preset = presets.find((p) => p.id === choice);
  const backup =
    group === "manual" ? undefined : presets.find((p) => p.id === backupId);
  const manualList = manual.split(/[\s,]+/).filter(Boolean);
  const manualBad = manualList.filter((s) => !usable(s));
  const servers =
    group === "manual"
      ? manualList.slice(0, 4)
      : planServers(preset, backup, ipv6);
  const resolved = view?.mode === "resolved";
  const supported = resolved || view?.mode === "file";
  // Required TLS needs a certificate name for every server.
  const tlsReady =
    servers.length > 0 && servers.every((s) => tlsName(s, presets));
  const encryption: EncryptedDNS = resolved ? tls : "off";
  const blocked = encryption === "strict" && !tlsReady;
  const inUse = view
    ? view.mode === "resolved"
      ? (view.active ?? [])
      : view.current
    : [];
  // The fastest preset with correct answers: best median latency of its first server.
  const fastest = useMemo(() => {
    let best: { id: string; rtt: number } | undefined;
    for (const p of presets.filter((x) => x.group === group)) {
      const probe = probes[p.servers[0]];
      if (trustworthy(probe) && (!best || probe.rtt_ms < best.rtt))
        best = { id: p.id, rtt: probe.rtt_ms };
    }
    return best?.id;
  }, [presets, probes, group]);

  async function test(list?: string[]) {
    setTesting(true);
    setTestError("");
    try {
      const out = await api<DNSProbe[]>("dns/test", { servers: list ?? [] });
      const next = {
        ...probes,
        ...Object.fromEntries(out.map((p) => [p.server, p])),
      };
      setProbes(next);
      return next;
    } catch (e) {
      setTestError(errorMessage(e));
      return undefined;
    } finally {
      setTesting(false);
    }
  }
  async function suggest() {
    if (!role) return;
    setOutcome(undefined);
    const tested = await test();
    if (!tested) return;
    const s = suggestDNS(role, presets, tested, resolved);
    if (!s) {
      setOutcome({ ok: false, text: t("dnsSuggestNone") });
      return;
    }
    const first = presets.find((p) => p.id === s.primary)!;
    const second = presets.find((p) => p.id === s.backup);
    setGroup(first.group);
    setChoice(first.id);
    setBackupId(second?.id ?? "");
    setIPv6(false);
    setTLS(s.tls);
    setOutcome({
      ok: true,
      text: t("dnsSuggested").replace(
        "{p}",
        second
          ? `${first.name} · ${t("dnsSuggestedBackup").replace("{p}", second.name)}`
          : first.name,
      ),
    });
  }
  async function change(request: unknown) {
    setBusy(true);
    try {
      await run(request);
    } finally {
      setBusy(false);
      await reload();
    }
  }
  const apply = () =>
    setConfirm({
      title: t("dnsApplyTitle"),
      body:
        t(
          view?.mode === "resolved" ? "dnsApplyResolved" : "dnsApplyFile",
        ).replace("{s}", servers.map((s) => s.split("#")[0]).join(", ")) +
        (encryption !== "off" ? ` ${t("dnsApplyTLS")}` : ""),
      action: t("dnsApply"),
      run: () =>
        change({ action: "dns-apply", dns: { servers, tls: encryption } }),
    });
  const restore = () =>
    setConfirm({
      title: t("dnsRestoreTitle"),
      body: t("dnsRestoreBody").replace(
        "{s}",
        view?.original.join(", ") || t("dnsOriginalUnknown"),
      ),
      action: t("dnsRestore"),
      destructive: true,
      run: () => change({ action: "dns-restore" }),
    });

  return (
    <div className="page-stack">
      <PageTitle title={t("optimize")} description={t("optimizeIntro")} />
      {tabs}
      {error && (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      <div className="dns-layout">
        <Card className="dns-current">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <ServerCog className="size-4" aria-hidden />
              {t("dnsCurrent")}
              <HelpTip label={t("dnsCurrent")}>
                {t("dnsPersistHelp")}
                {view?.mode === "resolved" && <> {t("dnsStubHelp")}</>}
              </HelpTip>
            </CardTitle>
            <CardDescription>
              {view ? t(`dnsMode_${view.mode}`) : t("loading")}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <p className="text-xs text-muted-foreground">
              {t(view?.mode === "resolved" ? "dnsActiveGlobal" : "dnsCurrent")}
            </p>
            <ul className="flex flex-wrap gap-2" dir="ltr">
              {inUse.length ? (
                inUse.map((s) => (
                  <li key={s}>
                    <Badge variant="outline" className="font-mono">
                      {s}
                    </Badge>
                  </li>
                ))
              ) : (
                <li className="text-sm text-muted-foreground">—</li>
              )}
            </ul>
            {view?.managed && (
              <div className="flex flex-col gap-1 text-sm">
                <span className="text-muted-foreground">
                  {t("dnsConfiguredServers")}
                </span>
                <bdi dir="ltr" className="break-words font-mono text-xs">
                  {view.servers.join(", ") || "—"}
                </bdi>
              </div>
            )}
            {view?.managed && view.tls && view.tls !== "off" && (
              <p className="flex items-center gap-1.5 text-sm">
                <Lock className="size-4 text-success-text" aria-hidden />
                {t("dnsEncrypted").replace("{m}", t(`dnsTLS_${view.tls}`))}
              </p>
            )}
            {view?.managed ? (
              <div className="flex flex-col gap-2">
                <p className="flex items-center gap-1.5 text-sm text-success-text">
                  <CheckCircle2 className="size-4" aria-hidden />
                  {t("dnsManaged")}
                </p>
                <p className="text-xs text-muted-foreground">
                  {t("dnsOriginal")}:{" "}
                  <bdi dir="ltr">
                    {view.original.join(", ") || t("dnsOriginalUnknown")}
                  </bdi>
                </p>
                <Button
                  variant="outline"
                  size="sm"
                  className="self-start"
                  disabled={busy}
                  onClick={restore}
                >
                  <RotateCcw data-icon="inline-start" />
                  {t("dnsRestore")}
                </Button>
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">
                {t("dnsNotManaged")}
              </p>
            )}
            {view && !supported && (
              <Alert>
                <AlertDescription>
                  {t(`dnsUnsupported_${view.mode}`)}
                </AlertDescription>
              </Alert>
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="min-w-0">
                <CardTitle className="flex items-center gap-2">
                  <Globe2 className="size-4" aria-hidden />
                  {t("dnsChoose")}
                  <HelpTip label={t("dnsChoose")}>{t("dnsChooseHelp")}</HelpTip>
                </CardTitle>
              </div>
              <Button
                variant="outline"
                size="sm"
                disabled={testing}
                onClick={() => void test()}
              >
                {testing ? (
                  <Loader2 data-icon="inline-start" className="animate-spin" />
                ) : (
                  <Gauge data-icon="inline-start" />
                )}
                {t(testing ? "dnsTesting" : "dnsTestAll")}
              </Button>
            </div>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <Suggestion
              role={role}
              detected={detected}
              onRole={(next) => {
                setRole(next);
                setOutcome(undefined);
              }}
              testing={testing}
              onSuggest={() => void suggest()}
              outcome={outcome}
            />
            <Segmented
              label={t("dnsChoose")}
              value={group}
              onChange={(v) => setGroup(v as typeof group)}
              options={[
                { value: "global", label: t("dnsGroupGlobal") },
                { value: "iran", label: t("dnsGroupIran") },
                { value: "manual", label: t("dnsGroupManual") },
              ]}
            />
            {testError && (
              <Alert variant="destructive">
                <AlertDescription>{testError}</AlertDescription>
              </Alert>
            )}
            {group === "manual" ? (
              <div className="flex flex-col gap-2">
                <label htmlFor="dns-manual" className="text-sm font-medium">
                  {t("dnsManualLabel")}
                </label>
                <textarea
                  id="dns-manual"
                  dir="ltr"
                  rows={3}
                  className="dns-textarea"
                  placeholder={"1.1.1.1\n8.8.8.8"}
                  value={manual}
                  onChange={(e) => setManual(e.target.value)}
                  aria-invalid={
                    manualBad.length > 0 || manualList.length > 4 || undefined
                  }
                />
                <p
                  className={
                    manualBad.length || manualList.length > 4
                      ? "text-xs text-destructive"
                      : "text-xs text-muted-foreground"
                  }
                >
                  {manualBad.length
                    ? t("dnsManualBad").replace("{s}", manualBad.join(", "))
                    : manualList.length > 4
                      ? t("dnsManualTooMany")
                      : t("dnsManualHelp")}
                </p>
                {manualList.length > 0 && !manualBad.length && (
                  <div className="flex flex-col gap-1.5">
                    {manualList.slice(0, 4).map((entry) => {
                      const s = entry.split("#")[0];
                      return (
                        <div key={entry} className="dns-row" data-static>
                          <span className="dns-row-body">
                            <span className="dns-row-top">
                              <bdi dir="ltr" className="font-mono text-sm">
                                {s}
                              </bdi>
                              <Latency probe={probes[s]} />
                            </span>
                            {probes[s]?.check && (
                              <span className="dns-tags">
                                <AnswerCheck probe={probes[s]} />
                              </span>
                            )}
                          </span>
                        </div>
                      );
                    })}
                    <Button
                      variant="ghost"
                      size="sm"
                      className="self-start"
                      disabled={testing}
                      onClick={() =>
                        void test(
                          manualList.slice(0, 4).map((s) => s.split("#")[0]),
                        )
                      }
                    >
                      <Gauge data-icon="inline-start" />
                      {t("dnsTestThese")}
                    </Button>
                  </div>
                )}
              </div>
            ) : (
              <div
                className="flex flex-col gap-1.5"
                role="radiogroup"
                aria-label={t("dnsChoose")}
              >
                {presets
                  .filter((p) => p.group === group)
                  .map((p) => {
                    const probe = probes[p.servers[0]];
                    const used =
                      view?.managed &&
                      p.servers.every((s) => view.servers.includes(s));
                    return (
                      <label
                        key={p.id}
                        className="dns-row"
                        data-checked={choice === p.id || undefined}
                      >
                        <input
                          type="radio"
                          name="dns-preset"
                          className="sr-only"
                          checked={choice === p.id}
                          onChange={() => {
                            setChoice(p.id);
                            if (backupId === p.id) setBackupId("");
                          }}
                        />
                        <span className="dns-radio" aria-hidden />
                        <span className="dns-row-body">
                          <span className="dns-row-top">
                            <span className="dns-name">{p.name}</span>
                            <Latency probe={probe} />
                          </span>
                          <bdi dir="ltr" className="dns-servers">
                            {p.servers.map((s) => (
                              <span key={s}>{s}</span>
                            ))}
                          </bdi>
                          {(fastest === p.id ||
                            used ||
                            probe?.check ||
                            p.tls) && (
                            <span className="dns-tags">
                              {fastest === p.id && (
                                <Badge className="gap-1" variant="secondary">
                                  <Zap className="size-3" aria-hidden />
                                  {t("dnsFastest")}
                                </Badge>
                              )}
                              {used && (
                                <Badge variant="outline" className="gap-1">
                                  <CheckCircle2
                                    className="size-3"
                                    aria-hidden
                                  />
                                  {t("dnsInUse")}
                                </Badge>
                              )}
                              <AnswerCheck probe={probe} />
                              {p.tls && (
                                <Badge variant="outline" className="gap-1">
                                  <Lock className="size-3" aria-hidden />
                                  {t("dnsOffersTLS")}
                                </Badge>
                              )}
                            </span>
                          )}
                        </span>
                      </label>
                    );
                  })}
                {group === "iran" && (
                  <p className="mt-1 text-xs text-muted-foreground">
                    {t("dnsIranHelp")}
                  </p>
                )}
              </div>
            )}
            {group !== "manual" && preset && (
              <div className="dns-options">
                <div className="dns-option">
                  <label htmlFor="dns-backup" className="text-sm font-medium">
                    {t("dnsBackup")}
                  </label>
                  <NativeSelect
                    id="dns-backup"
                    className="w-full sm:w-56"
                    value={backupId}
                    onChange={(e) => setBackupId(e.target.value)}
                  >
                    <NativeSelectOption value="">
                      {t("dnsBackupNone")}
                    </NativeSelectOption>
                    {(["global", "iran"] as const).map((g) => (
                      <optgroup
                        key={g}
                        label={t(
                          g === "global" ? "dnsGroupGlobal" : "dnsGroupIran",
                        )}
                      >
                        {presets
                          .filter((p) => p.group === g && p.id !== preset.id)
                          .map((p) => (
                            <NativeSelectOption key={p.id} value={p.id}>
                              {p.name}
                            </NativeSelectOption>
                          ))}
                      </optgroup>
                    ))}
                  </NativeSelect>
                  <p className="text-xs text-muted-foreground">
                    {t("dnsBackupHelp")}
                  </p>
                </div>
                {preset.ipv6.length > 0 && (
                  <label className="flex items-center justify-between gap-3 text-sm">
                    {t("dnsAddIPv6")}
                    <Switch checked={ipv6} onCheckedChange={setIPv6} />
                  </label>
                )}
              </div>
            )}
            {view && (
              <div className="dns-option">
                <span className="flex items-center gap-1.5 text-sm font-medium">
                  <Lock className="size-4" aria-hidden />
                  {t("dnsTLS")}
                  <HelpTip label={t("dnsTLS")}>{t("dnsTLSHelp")}</HelpTip>
                </span>
                {resolved ? (
                  <>
                    <Segmented
                      label={t("dnsTLS")}
                      value={encryption}
                      onChange={(v) => setTLS(v as EncryptedDNS)}
                      options={[
                        { value: "off", label: t("dnsTLS_off") },
                        {
                          value: "opportunistic",
                          label: t("dnsTLS_opportunistic"),
                        },
                        { value: "strict", label: t("dnsTLS_strict") },
                      ]}
                    />
                    {blocked && servers.length > 0 && (
                      <p className="text-xs text-destructive">
                        {t("dnsTLSNeedsNames")}
                      </p>
                    )}
                  </>
                ) : (
                  <p className="text-xs text-muted-foreground">
                    {t("dnsTLSUnsupported")}
                  </p>
                )}
              </div>
            )}
            <div className="flex flex-wrap items-center justify-between gap-3 border-t pt-4">
              <p className="min-w-0 text-xs text-muted-foreground">
                {servers.length ? (
                  <>
                    {t("dnsWillUse")}{" "}
                    <bdi dir="ltr" className="font-mono">
                      {servers.map((s) => s.split("#")[0]).join(", ")}
                    </bdi>
                    {encryption !== "off" && (
                      <>
                        {" · "}
                        {t("dnsEncrypted").replace(
                          "{m}",
                          t(`dnsTLS_${encryption}`),
                        )}
                      </>
                    )}
                  </>
                ) : (
                  t("dnsPickOne")
                )}
              </p>
              <Button
                disabled={
                  !supported ||
                  busy ||
                  !servers.length ||
                  blocked ||
                  manualBad.length > 0 ||
                  (group === "manual" && manualList.length > 4)
                }
                onClick={apply}
              >
                {busy && (
                  <Loader2 data-icon="inline-start" className="animate-spin" />
                )}
                {t("dnsApply")}
              </Button>
            </div>
          </CardContent>
        </Card>
      </div>
      <Confirm request={confirm} onClose={() => setConfirm(undefined)} />
    </div>
  );
}
