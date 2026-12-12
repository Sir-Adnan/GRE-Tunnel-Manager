// Live throughput components: the page's one poll (provider) and the
// per-connection badge. State and hooks: ./use-live.ts.
import type { ReactNode } from "react";
import { useContext } from "react";
import { ArrowDown, ArrowUp } from "lucide-react";
import { RateCapsule } from "@/components/RateCapsule";
import { bitRate } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { isIdle } from "@/lib/packet-flow";
import { SpeedPeek } from "./SpeedPeek";
import { LiveContext, useLive, useLiveTraffic } from "./use-live";

export function LiveTrafficProvider({
  enabled = true,
  uncounted,
  children,
}: {
  enabled?: boolean;
  /** Ids shown but left out of the combined total (GRE tunnels). */
  uncounted?: ReadonlySet<string>;
  children: ReactNode;
}) {
  const live = useLiveTraffic(enabled, uncounted);
  return <LiveContext.Provider value={live}>{children}</LiveContext.Provider>;
}

/**
 * A connection's live rate, or the sum of several: a capsule beside a name,
 * or two plain lines in a table column (`is-column`). Renders nothing until a
 * rate exists, so lists without collection stay quiet.
 */
export function LiveRateBadge({
  id,
  name,
  className,
}: {
  id: string | readonly string[];
  /** With one connection's name, the speed opens its last minute. */
  name?: string;
  className?: string;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { ready, rates } = useLive();
  const known = [id].flat().flatMap((one: string) => rates[one] ?? []);
  if (!ready || !known.length) return null;
  const r = known.reduce((a, b) => ({
    received: a.received + b.received,
    sent: a.sent + b.sent,
  }));
  const opens = name && typeof id === "string";
  if (!className?.includes("is-column"))
    return opens ? (
      <SpeedPeek id={id} name={name}>
        <RateCapsule {...r} action={t("speedOpen")} className={className} />
      </SpeedPeek>
    ) : (
      <RateCapsule {...r} className={className} />
    );
  const look = {
    className: `live-rate ${className}`,
    "data-idle": isIdle(r.received + r.sent) || undefined,
    title: t(opens ? "speedOpen" : "liveRateHelp"),
  };
  const lines = (
    <>
      <span className="sr-only">{t("liveRate")}: </span>
      <span className="live-rate-dir" data-way="in">
        <ArrowDown aria-hidden />
        <span className="sr-only">{t("received")} </span>
        <bdi dir="ltr">{bitRate(r.received, locale)}</bdi>
      </span>
      <span className="live-rate-dir" data-way="out">
        <ArrowUp aria-hidden />
        <span className="sr-only">{t("sent")} </span>
        <bdi dir="ltr">{bitRate(r.sent, locale)}</bdi>
      </span>
    </>
  );
  if (!opens) return <span {...look}>{lines}</span>;
  return (
    <SpeedPeek id={id} name={name}>
      <button type="button" {...look}>
        {lines}
        <span className="sr-only">· {t("speedOpen")}</span>
      </button>
    </SpeedPeek>
  );
}
