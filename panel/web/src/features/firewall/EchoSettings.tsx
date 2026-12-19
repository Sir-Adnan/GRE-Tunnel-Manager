import { useState } from "react";
import { Radio, TriangleAlert, ChevronDown } from "lucide-react";
import { Choice, TextField } from "@/components/shared";
import { Button } from "@/components/ui/button";
import { useT } from "@/lib/i18n";
import {
  counter,
  sourceFamily,
  type FirewallSettings,
  type FirewallStatus,
  type EchoPolicy,
  type EchoFamily,
} from "./model";
import {
  families,
  echoProblem,
  withEcho,
  privateSources,
  parseTrusted,
} from "./echo";
import { useNumber } from "./text";

type Props = {
  settings: FirewallSettings;
  status: FirewallStatus;
  addresses: string[];
  busy: boolean;
  change: (next: FirewallSettings) => void;
};
export function EchoSettings(props: Props) {
  const t = useT();
  return (
    <section className="fw-section" aria-labelledby="fw-echo">
      <div className="fw-section-head">
        <h2 className="fw-section-title flex items-center gap-2" id="fw-echo">
          <Radio className="size-5 text-primary-text" aria-hidden />
          {t("echoTitle")}
        </h2>
      </div>
      <p className="text-body text-muted-foreground">{t("echoIntro")}</p>
      <div className="grid gap-3 lg:grid-cols-2">
        {families.map((f) => (
          <Family key={f} f={f} {...props} />
        ))}
      </div>
      {families.some((f) => props.settings.echo?.[f]) && (
        <div className="fw-note">
          <TriangleAlert className="size-4 shrink-0" aria-hidden />
          <p>{t("echoImpact")}</p>
        </div>
      )}
    </section>
  );
}
function Family({
  f,
  status,
  addresses,
  settings,
  busy,
  change,
}: Props & { f: EchoFamily }) {
  const t = useT(),
    format = useNumber();
  const id = "fw-echo" + f,
    p = settings.echo?.[f],
    ignored = status.echo_ignore?.[f];
  const [text, setText] = useState((p?.sources || []).join("\n"));
  const set = (v?: EchoPolicy) => change(withEcho(settings, f, v));
  const error = echoProblem({ ...settings, echo: { [f]: p } });
  const options = (items: string[], selected?: string) => [
    { label: t("echoAny"), value: "" },
    ...[...new Set([...items, ...(selected ? [selected] : [])])].map((x) => ({
      value: x,
      label: x,
    })),
  ];
  function mode(v: string) {
    if (v === "default") return set();
    const scope = { interface: p?.interface, destination: p?.destination };
    if (v === "limit") set({ ...scope, mode: "limit", rate: 10 });
    else if (v === "allow")
      set({ ...scope, mode: "allow", sources: parseTrusted(text) });
    else set({ ...scope, mode: "block" });
  }
  return (
    <fieldset
      className="surface grid min-w-0 content-start gap-3 rounded-xl border p-[var(--card-pad-sm)]"
      disabled={busy}
    >
      <div className="flex flex-wrap items-center gap-2">
        <bdi className="font-mono text-body font-semibold" dir="ltr">
          IPv{f}
        </bdi>
        <span className="fw-chip" data-tone={ignored ? "problem" : undefined}>
          {t(
            ignored === undefined
              ? "echoUnknown"
              : ignored
                ? "echoIgnored"
                : "echoEnabled",
          )}
        </span>
        {p && (
          <span className="ms-auto text-caption tabular-nums text-muted-foreground">
            {t("fwBlocked").replace("{n}", format(counter(status, "echo" + f)))}
          </span>
        )}
      </div>
      {ignored && <p className="fw-note">{t("echoConflict")}</p>}
      <Choice
        id={id}
        label={t("echoPolicy") + " IPv" + f}
        labelHidden
        value={p?.mode ?? "default"}
        onChange={mode}
        choices={[
          { value: "default", label: t("echoDefault") },
          { value: "limit", label: t("echoLimit") },
          { value: "allow", label: t("echoAllow") },
          { value: "block", label: t("echoBlock") },
        ]}
      />
      {!p && (
        <p className="text-caption text-muted-foreground">{t("echoSystem")}</p>
      )}
      {p?.mode === "limit" && (
        <TextField
          type="number"
          dir="ltr"
          id={id + "-rate"}
          min={1}
          max={1000}
          label={t("echoRate")}
          description={t("echoRateHint")}
          error={error ? t(error) : undefined}
          value={p.rate || ""}
          onChange={(e) => set({ ...p, rate: Number(e.target.value) })}
        />
      )}
      {p?.mode === "allow" && (
        <div className="fw-field">
          <label htmlFor={id + "-sources"} className="text-body font-medium">
            {t("echoTrusted")}
          </label>
          <textarea
            className="dns-textarea"
            rows={3}
            dir="ltr"
            id={id + "-sources"}
            value={text}
            spellCheck={false}
            aria-invalid={Boolean(error)}
            placeholder={f === "4" ? "192.0.2.8" : "2001:db8::8"}
            onChange={(e) => {
              setText(e.target.value);
              set({ ...p, sources: parseTrusted(e.target.value) });
            }}
          />
          {error && (
            <p className="text-caption text-destructive" role="alert">
              {t(error)}
            </p>
          )}
          <Button
            className="self-start"
            type="button"
            variant="outline"
            size="sm"
            onClick={() => {
              const sources = [
                ...new Set([...parseTrusted(text), ...privateSources[f]]),
              ];
              setText(sources.join("\n"));
              set({ ...p, sources });
            }}
          >
            {t("echoPrivate")}
          </Button>
        </div>
      )}
      {p && (
        <details
          className="group border-t pt-2"
          open={p.interface || p.destination ? true : undefined}
        >
          <summary className="flex min-h-11 cursor-pointer items-center gap-2 text-body font-medium">
            {t("echoScope")}
            <bdi
              className="ms-auto truncate text-caption text-muted-foreground"
              dir="ltr"
            >
              {[p.interface, p.destination].filter(Boolean).join(" · ") ||
                t("echoAny")}
            </bdi>
            <ChevronDown className="size-4 shrink-0 group-open:rotate-180" />
          </summary>
          <div className="grid gap-3 pt-1">
            <Choice
              id={id + "-iface"}
              label={t("echoInterface")}
              value={p.interface || ""}
              choices={options(
                status.echo_interfaces ?? status.uplinks,
                p.interface,
              )}
              onChange={(x) => set({ ...p, interface: x || undefined })}
            />
            <Choice
              id={id + "-ip"}
              label={t("echoAddress")}
              value={p.destination || ""}
              choices={options(
                addresses.filter(
                  (x) => sourceFamily(x) === Number(f) && !x.includes("/"),
                ),
                p.destination,
              )}
              onChange={(x) => set({ ...p, destination: x || undefined })}
            />
            <p className="text-caption text-muted-foreground">
              {t("echoScopeHint")}
            </p>
          </div>
        </details>
      )}
    </fieldset>
  );
}
