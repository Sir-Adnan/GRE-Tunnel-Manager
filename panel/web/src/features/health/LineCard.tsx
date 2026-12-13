// One card for the fault every path shares: this server's own line loses
// packets. It shows what was measured, whom it affects and what helps.
import { useContext, useId, useState } from "react";
import { ChevronDown, Server } from "lucide-react";
import { Button } from "@/components/ui/button";
import type { HealthOwner, HealthView } from "@/features/operations/types";
import { bitRate } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { percent } from "./format";
import { fullPort, lineAdvice } from "./line";

export function LineCard({
  line,
  host,
  owners,
  onShow,
}: {
  line: NonNullable<HealthView["line"]>;
  host: HealthView["host"];
  owners: readonly HealthOwner[];
  /** Opens a path's row in the list below. */
  onShow: (owner: string) => void;
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const [open, setOpen] = useState(false);
  const id = useId();
  const rate = (bps?: number) => bitRate(bps == null ? bps : bps / 8, locale);
  const busiest = Math.max(line.received_bps ?? 0, line.transmitted_bps ?? 0);
  const port = fullPort(line.peak_bps);
  const steal = host?.steal_percent;
  const facts = [
    line.path_loss != null && [
      "linePathLoss",
      percent(line.path_loss, locale),
      true,
    ],
    line.loss != null && [
      "lineGatewayLoss",
      percent(line.loss, locale),
      line.trouble === "gateway",
    ],
    line.peak_bps != null && ["linePeak", rate(line.peak_bps), Boolean(port)],
    busiest > 0 && ["lineAverage", rate(busiest), false],
    steal != null &&
      steal >= 5 && ["healthSteal", percent(steal, locale), steal >= 10],
  ].filter((fact) => fact !== false) as [string, string, boolean][];
  const affected = owners.filter((o) => line.affected?.includes(o.owner));
  return (
    <li className="problem-card line-card" data-status="degraded">
      <div className="problem-head">
        <span className="engine-icon">
          <Server aria-hidden />
        </span>
        <span className="problem-name">
          <strong>{t("lineTitle")}</strong>
          <span>
            <small>{t("qualityHour")}</small>
          </span>
        </span>
      </div>
      <div className="problem-cause">
        <strong>
          {t(line.trouble === "gateway" ? "lineGateway" : "lineNetwork")}
        </strong>
        <p>
          {t(
            line.trouble === "gateway" ? "lineGatewayHelp" : "lineNetworkHelp",
          )}
        </p>
      </div>
      <div className="problem-actions">
        <Button
          size="sm"
          variant="outline"
          aria-expanded={open}
          aria-controls={id}
          onClick={() => setOpen((v) => !v)}
        >
          {t("lineWhat")}
          <ChevronDown
            data-icon="inline-end"
            className={open ? "rotate-180" : undefined}
          />
        </Button>
      </div>
      <div className="line-more">
        <dl className="line-facts">
          {facts.map(([key, value, hot]) => (
            <div key={key} data-hot={hot || undefined}>
              <dt>{t(key)}</dt>
              <dd>
                <bdi dir="ltr">{value}</bdi>
              </dd>
            </div>
          ))}
        </dl>
        <p className="line-paths">
          <span>{t("lineAffected")}</span>
          {affected.map((o) => (
            <button key={o.owner} type="button" onClick={() => onShow(o.owner)}>
              <bdi>{o.name}</bdi>
            </button>
          ))}
        </p>
        {open && (
          <ol id={id} className="line-advice">
            {lineAdvice(line, host).map((key) => (
              <li key={key}>
                {t(`lineAdvice_${key}`).replace(
                  "{port}",
                  port ? rate(port) : "",
                )}
              </li>
            ))}
          </ol>
        )}
      </div>
    </li>
  );
}
