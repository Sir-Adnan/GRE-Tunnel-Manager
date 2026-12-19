// The destination stop of a route line: one address (tap to copy) or the
// first with a count that opens the full list, each with its state and
// copyable there.
import { DestinationActions } from "./pool/DestinationActions";
import { policyLabel } from "./nft-policy";
import { MaintenanceLabel } from "./MaintenanceLabel";
import { useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { Check, ChevronDown, Copy, Server } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  Popover,
  PopoverTrigger,
  PopoverContent,
} from "@/components/ui/popover";
import { HelpTip } from "@/components/help";
import { milliseconds } from "@/features/health/format";
import { copyText } from "@/lib/clipboard";
import { endpointText, number } from "@/lib/format";
import type { Connection } from "@/lib/api";
import { focusContainer } from "@/lib/focus";
import { LocaleContext, useT } from "@/lib/i18n";
import { isOut, type TargetState } from "./route-line";

/**
 * An address never breaks inside an IPv4 address or a port: the only break
 * is between the two. Long IPv6 addresses may still break at any point.
 */
function Endpoint({ ip, port }: { ip: string; port: number }) {
  const v6 = ip.includes(":");
  return (
    <bdi dir="ltr" className="endpoint-value" data-v6={v6 || undefined}>
      <span>{v6 ? `[${ip}]` : ip}</span>
      <wbr />
      <span>:{port}</span>
    </bdi>
  );
}

/** Copies a value and remembers which one for a moment, so its icon can answer. */
function useCopied() {
  const t = useT();
  const [copied, setCopied] = useState<string>();
  const timer = useRef<number>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  const copy = async (text: string) => {
    if (!(await copyText(text))) return void toast.error(t("copyFailed"));
    toast.success(`${t("copied")}: ${text}`);
    setCopied(text);
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setCopied(undefined), 1600);
  };
  return { copied, copy };
}

const CopyIcon = ({ done }: { done: boolean }) =>
  done ? (
    <Check aria-hidden className="route-hint is-done" />
  ) : (
    <Copy aria-hidden className="route-hint" />
  );

/** One dot per destination, colored by its state; eight at most. */
function TargetDots({ states }: { states: TargetState[] }) {
  return (
    <span className="target-dots" aria-hidden>
      {states.slice(0, 8).map((state, i) => (
        <i key={i} data-status={isOut(state) ? "down" : state.status} />
      ))}
    </span>
  );
}

export function Destinations({
  connection,
  states,
  ping,
}: {
  connection: Connection;
  states: TargetState[];
  /** The answer time under the address, where the line lies in a row. */
  ping?: ReactNode;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { copied, copy } = useCopied();
  const [open, setOpen] = useState(false);
  const { targets } = connection;
  const first = targets.find((t) => !t.maintenance);
  if (!first) return <span className="route-stop is-target">—</span>;
  const stop = (
    <>
      <span
        className="route-end"
        data-many={targets.length > 1 || undefined}
        aria-hidden
      >
        <Server />
      </span>
      <span className="route-text">
        <span className="route-address">
          <Endpoint ip={first.ip} port={first.port} />
        </span>
        {/* Every row has this line, so addresses stand at one height. */}
        <span className="route-meta">
          {ping}
          <TargetDots states={states} />
          <TargetsNote connection={connection} states={states} />
        </span>
      </span>
    </>
  );
  if (targets.length === 1) {
    const text = endpointText(first.ip, first.port);
    return (
      <button
        type="button"
        className="route-stop is-target"
        aria-label={`${t("destination")}: ${t("copy")} ${text}`}
        title={t("copy")}
        onClick={() => void copy(text)}
      >
        {stop}
        <CopyIcon done={copied === text} />
      </button>
    );
  }
  return (
    <Popover
      open={open}
      onOpenChange={(next) => {
        if (next) toast.dismiss("pool-completed");
        setOpen(next);
      }}
    >
      <PopoverTrigger asChild>
        <button
          type="button"
          className="route-stop is-target"
          aria-label={`${t("viewDestinations")} · ${connection.name}`}
        >
          {stop}
          <ChevronDown aria-hidden className="route-hint" />
        </button>
      </PopoverTrigger>
      {/* Focus the list itself, not its first control: that is the weight
          help, whose tooltip would otherwise open on top of the list. */}
      <PopoverContent
        className="target-sheet w-88"
        collisionPadding={10}
        align="start"
        onOpenAutoFocus={focusContainer}
      >
        <div className="flex items-center justify-between gap-2">
          <span className="flex items-center gap-2 font-medium">
            {t("destinations")}
            <Badge variant="secondary">{policyLabel(connection, t)}</Badge>
          </span>
          <HelpTip>{t("weightHelp")}</HelpTip>
        </div>
        <ul aria-label={t("destinations")}>
          {targets.map((target, i) => {
            const text = endpointText(target.ip, target.port);
            const state = states[i];
            const status = isOut(state) ? "down" : state.status;
            return (
              <li className="flex items-center" key={i}>
                <button
                  type="button"
                  className="min-w-0 flex-1"
                  aria-label={`${t("copy")} ${text}`}
                  onClick={() => void copy(text)}
                >
                  <i className="target-dot" data-status={status} aria-hidden />
                  <span className="route-address">
                    <Endpoint ip={target.ip} port={target.port} />
                  </span>
                  <CopyIcon done={copied === text} />
                  <span className="target-facts">
                    <span>
                      {t("weight")}:{" "}
                      <bdi dir="ltr">{number(target.weight, locale)}</bdi>
                    </span>
                    {target.backup && !target.maintenance && (
                      <MaintenanceLabel target={target} />
                    )}
                    {target.maintenance ? (
                      <MaintenanceLabel target={target} />
                    ) : state.excluded ? (
                      <span data-status="down">{t("routeSetAside")}</span>
                    ) : (
                      status !== "unknown" && (
                        <span data-status={status}>
                          {state.ms != null ? (
                            <bdi dir="ltr">
                              {milliseconds(state.ms, locale)}
                            </bdi>
                          ) : (
                            t(
                              `health${status[0].toUpperCase()}${status.slice(1)}`,
                            )
                          )}
                        </span>
                      )
                    )}
                  </span>
                </button>
                <DestinationActions
                  row={connection}
                  index={i + 1}
                  close={() => setOpen(false)}
                />
              </li>
            );
          })}
        </ul>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() =>
            void copy(targets.map((x) => endpointText(x.ip, x.port)).join("\n"))
          }
        >
          <Copy data-icon="inline-start" />
          {t("copyAll")}
        </Button>
      </PopoverContent>
    </Popover>
  );
}

/** "6 destinations, Round robin", "One destination", or how many are out. */
function TargetsNote({
  connection,
  states,
}: {
  connection: Connection;
  states: TargetState[];
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const out = states.filter(isOut).length;
  const total = number(states.length, locale);
  if (out)
    return (
      <span data-status="down">
        {t("routeTargetsOut")
          .replace("{n}", number(out, locale))
          .replace("{m}", total)}
      </span>
    );
  if (states.length === 1) return <span>{t("routeOneTarget")}</span>;
  // Two parts: where the line is short, the policy goes and the count stays.
  return (
    <>
      <span>{t("routeTargets").replace("{n}", total)}</span>
      <span>· {policyLabel(connection, t)}</span>
    </>
  );
}
