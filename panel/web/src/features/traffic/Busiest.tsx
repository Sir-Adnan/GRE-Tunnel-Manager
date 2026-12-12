// Who moves the traffic right now: ranked rows with both directions, the
// share of everything and one split bar against the first row. Rows glide
// when the order changes.
import { useContext, useRef } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { bitRate, number } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { useFlip } from "@/lib/use-flip";
import { share } from "./live-chart";
import { LiveRateBadge } from "./live";
import { useBusiest, useLive } from "./use-live";
import type { TrafficResource } from "./resources";

const shown = 5;

export function Busiest({
  resources,
  onDetails,
}: {
  resources: TrafficResource[];
  onDetails: (id: string) => void;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const live = useLive();
  const moving = useBusiest(Infinity).map((r) => ({
    ...r,
    resource: resources.find((x) => x.id === r.id),
  }));
  // A GRE tunnel carries the forwards over it: it ranks only where nothing else moves.
  const counted = moving.filter((r) => r.resource?.engine !== "gre");
  const ranked = counted.length ? counted : moving;
  const rows = ranked.slice(0, shown);
  const total = ranked.reduce((sum, r) => sum + r.total, 0);
  const rest = ranked.slice(shown).reduce((sum, r) => sum + r.total, 0);
  const top = Math.max(1, ...rows.map((r) => r.total));
  const percentText = (value: number) =>
    `\u2066${value > 0 && value < 1 ? "<1" : number(value, locale)}%\u2069`;
  const list = useRef<HTMLOListElement>(null);
  useFlip(list, rows.map((r) => r.id).join());
  return (
    <Card className="busiest">
      <CardHeader>
        <CardTitle>{t("busiestNow")}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-1 flex-col">
        {!live.ready ? (
          <div className="flex flex-col gap-3">
            {[0, 1, 2, 3].map((i) => (
              <Skeleton key={i} className="h-12 w-full" />
            ))}
          </div>
        ) : rows.length === 0 ? (
          <p className="m-auto py-8 text-center text-sm text-muted-foreground">
            {t("busiestEmpty")}
          </p>
        ) : (
          <>
            <ol ref={list}>
              {rows.map((r, i) => (
                <li key={r.id} data-flip={r.id}>
                  <button type="button" onClick={() => onDetails(r.id)}>
                    <span className="busiest-rank">
                      {number(i + 1, locale)}
                    </span>
                    <span className="busiest-name">
                      <bdi>{r.resource?.name || r.id}</bdi>
                    </span>
                    <strong>
                      <bdi dir="ltr">{bitRate(r.total, locale)}</bdi>
                    </strong>
                    <LiveRateBadge id={r.id} />
                    <span className="busiest-share">
                      {t("busiestShare").replace(
                        "{p}",
                        percentText(share(r.total, total)),
                      )}
                    </span>
                    <span className="usage-split" aria-hidden>
                      <i
                        data-dir="received"
                        style={{ inlineSize: `${(100 * r.received) / top}%` }}
                      />
                      <i
                        data-dir="sent"
                        style={{ inlineSize: `${(100 * r.sent) / top}%` }}
                      />
                    </span>
                  </button>
                </li>
              ))}
            </ol>
            {rest > 0 && (
              <p className="busiest-rest">
                <span>
                  {t("busiestRest").replace(
                    "{n}",
                    number(ranked.length - shown, locale),
                  )}
                </span>
                <bdi dir="ltr">{bitRate(rest, locale)}</bdi>
              </p>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}
