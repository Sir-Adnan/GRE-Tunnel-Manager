// The answers of the form's checks: a line under the ports, a line under a
// destination and the list that "Test before saving" opens. Warnings inform;
// only the person decides whether to save.
import { useContext, type ReactNode } from "react";
import {
  CircleCheck,
  CircleX,
  Loader2,
  ShieldAlert,
  TriangleAlert,
} from "lucide-react";
import { endpoint } from "@/lib/api";
import { number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { locksOut, type PortConflict, type TestTarget } from "./preflight";
import type { PortState, TargetAnswer } from "./use-preflight";

type State = "ok" | "warn" | "bad" | "loading";
const icons = {
  ok: CircleCheck,
  warn: TriangleAlert,
  bad: CircleX,
  loading: Loader2,
};

function Note({ state, children }: { state: State; children: ReactNode }) {
  const Icon = icons[state];
  return (
    <p className="preflight-note" data-state={state}>
      <Icon aria-hidden className={state === "loading" ? "animate-spin" : ""} />
      <span>{children}</span>
    </p>
  );
}

function ConflictText({
  engine,
  conflict: c,
}: {
  engine: string;
  conflict: PortConflict;
}) {
  const t = useT();
  const fill = (key: string) =>
    t(key)
      .replace("{port}", `${c.port}/${c.protocol.toUpperCase()}`)
      .replace("{name}", c.name || c.owner || c.process || "");
  if (locksOut(engine, c)) return fill("preSSH");
  return fill(c.owner ? "preOwned" : c.process ? "preProcess" : "preTaken");
}

/** Whether the ports are free here; `engine` decides how serious SSH's port is. */
export function PortNote({
  engine,
  check,
  single,
}: {
  engine: string;
  check: PortState;
  /** The field holds one port, not a list. */
  single?: boolean;
}) {
  const t = useT();
  if (check.state === "idle" || check.state === "failed") return null;
  return (
    <div aria-live="polite" className="preflight-notes">
      {check.state === "checking" ? (
        <Note state="loading">
          {t(single ? "prePortChecking" : "prePortsChecking")}
        </Note>
      ) : check.conflicts.length ? (
        check.conflicts.slice(0, 4).map((c) => (
          <Note
            key={`${c.port}${c.protocol}`}
            state={locksOut(engine, c) ? "bad" : "warn"}
          >
            <ConflictText engine={engine} conflict={c} />
          </Note>
        ))
      ) : (
        <Note state="ok">{t(single ? "prePortFree" : "prePortsFree")}</Note>
      )}
    </div>
  );
}

export function TargetNote({
  target,
  answer,
  named,
}: {
  target: TestTarget;
  answer?: TargetAnswer;
  /** Lead with the address, where several answers are listed. */
  named?: boolean;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  if (!answer) return null;
  const lead = named && (
    <>
      <bdi dir="ltr" className="font-mono">
        {endpoint(target.address, target.port)}
      </bdi>{" "}
      ·{" "}
    </>
  );
  if (answer === "checking")
    return (
      <Note state="loading">
        {lead}
        {t("preTargetChecking")}
      </Note>
    );
  if (answer.ok)
    return (
      <Note state="ok">
        {lead}
        {t(answer.kind === "ping" ? "preTargetPing" : "preTargetOK").replace(
          "{ms}",
          number(answer.rtt_ms ?? 0, locale),
        )}
      </Note>
    );
  return (
    <Note state="warn">
      {lead}
      {t(
        answer.kind === "ping"
          ? "preTargetNoPing"
          : answer.error === "refused"
            ? "preTargetRefused"
            : "preTargetSilent",
      )}
    </Note>
  );
}

/** Everything the test found, as one list. */
export function TestResults({
  engine,
  ports,
  targets,
  unresolved,
}: {
  engine: string;
  ports: PortState;
  targets: { target: TestTarget; answer?: TargetAnswer }[];
  unresolved: string[];
}) {
  const t = useT();
  return (
    <section className="preflight-results" aria-live="polite">
      <h3>
        <ShieldAlert aria-hidden />
        {t("preTitle")}
      </h3>
      <PortNote engine={engine} check={ports} />
      {ports.state === "failed" && (
        <Note state="warn">{t("prePortsFailed")}</Note>
      )}
      {targets.map(({ target, answer }) => (
        <TargetNote
          key={`${target.address}|${target.port}`}
          target={target}
          answer={answer}
          named
        />
      ))}
      {unresolved.map((host) => (
        <Note key={host} state="bad">
          <bdi dir="ltr" className="font-mono">
            {host}
          </bdi>{" "}
          · {t("dnsNoAddress")}
        </Note>
      ))}
    </section>
  );
}
