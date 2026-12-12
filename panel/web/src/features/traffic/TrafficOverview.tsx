// The live half of the Traffic page: what is moving now and who moves it.
// When usage collection is off, one card explains it and turns it on.
import { useContext } from "react";
import { Activity, ArrowDown, ArrowUp, Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { HelpTip } from "@/components/help";
import { LivePace } from "@/components/LivePace";
import { bitRate, number, trafficBytes } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { Busiest } from "./Busiest";
import { LiveChart } from "./LiveChart";
import { useLive } from "./use-live";
import type { TrafficResource } from "./resources";

/** What is moving now: the combined speed over the last minute and the busiest connections. */
export function LiveOverview({
  resources,
  onDetails,
}: {
  resources: TrafficResource[];
  onDetails: (id: string) => void;
}) {
  return (
    <div className="traffic-overview">
      <LivePanel />
      <Busiest resources={resources} onDetails={onDetails} />
    </div>
  );
}

export function CollectionOff({
  busy,
  onEnable,
}: {
  busy: boolean;
  onEnable: () => void;
}) {
  const t = useT();
  return (
    <Card className="traffic-off">
      <CardContent className="flex flex-col items-start gap-4">
        <span className="traffic-off-icon" aria-hidden>
          <Activity />
        </span>
        <div className="flex max-w-xl flex-col gap-1.5">
          <h2 className="text-title font-semibold">{t("liveOffTitle")}</h2>
          <p className="text-sm text-muted-foreground">{t("liveOffBody")}</p>
        </div>
        <Button disabled={busy} onClick={onEnable}>
          {busy ? (
            <Loader2 data-icon="inline-start" className="animate-spin" />
          ) : (
            <Activity data-icon="inline-start" />
          )}
          {t("turnOnCollection")}
        </Button>
      </CardContent>
    </Card>
  );
}

/** A speed with its unit set smaller, so the digits lead. */
function Speed({ value }: { value?: number }) {
  const locale = useContext(LocaleContext);
  const [figure, unit] = bitRate(value, locale).split(" ");
  return (
    <bdi dir="ltr">
      {figure}
      {unit && <small> {unit}</small>}
    </bdi>
  );
}

function LivePanel() {
  const t = useT(),
    locale = useContext(LocaleContext);
  const live = useLive();
  const received = live.total.received.at(-1);
  const sent = live.total.sent.at(-1);
  const active = Object.values(live.rates).filter(
    (r) => r.received + r.sent >= 1,
  ).length;
  return (
    <Card className="traffic-live">
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <CardTitle>{t("liveThroughput")}</CardTitle>
            <HelpTip>{t("liveThroughputHelp")}</HelpTip>
          </div>
          <div className="flex items-center gap-3">
            {live.ready && (
              <span className="text-xs text-muted-foreground">
                {t("liveActive").replace("{n}", number(active, locale))}
              </span>
            )}
            <LivePace state={live.ready ? undefined : "liveMeasuring"} />
          </div>
        </div>
      </CardHeader>
      <CardContent className="flex flex-1 flex-col gap-4">
        <dl className="traffic-readouts">
          {(
            [
              ["received", ArrowDown, received],
              ["sent", ArrowUp, sent],
            ] as const
          ).map(([key, Icon, value]) => (
            <div key={key} data-dir={key}>
              <dt>
                <Icon aria-hidden />
                {t(key)}
              </dt>
              <dd>
                <Speed value={live.ready ? value : undefined} />
              </dd>
              <dd className="traffic-readout-detail">
                <bdi dir="ltr">
                  {live.ready && value != null
                    ? `${trafficBytes(value, locale)}/s`
                    : "—"}
                </bdi>
              </dd>
            </div>
          ))}
          <div className="traffic-readout-peak">
            <dt>{t("livePeak")}</dt>
            <dd>
              <Speed
                value={
                  live.ready && live.total.received.length
                    ? Math.max(
                        ...live.total.received.map(
                          (v, i) => v + (live.total.sent[i] ?? 0),
                        ),
                      )
                    : undefined
                }
              />
            </dd>
            <dd className="traffic-readout-detail">{t("livePeakHelp")}</dd>
          </div>
        </dl>
        <LiveChart received={live.total.received} sent={live.total.sent} />
      </CardContent>
    </Card>
  );
}
