// What a server shows in every form it takes: its load as short bars and the
// small facts that need attention.
import { useContext } from "react";
import { ArrowUpCircle, Eye, FileWarning, type LucideIcon } from "lucide-react";
import { trafficBytes, number } from "@/lib/format";
import { Meter } from "@/features/health/Indicators";
import { LocaleContext, useT } from "@/lib/i18n";
import type { ServerLoad, ServerNote } from "./server-model";

const icons: Record<ServerNote["key"], LucideIcon> = {
  serverOld: ArrowUpCircle,
  serverReportsOnly: Eye,
  serverNoReport: FileWarning,
};

export function ServerNotes({ notes }: { notes: ServerNote[] }) {
  const t = useT();
  if (!notes.length) return null;
  return (
    <span className="conn-badges">
      {notes.map(({ key, value = "", tone }) => {
        const Icon = icons[key];
        return (
          <span
            key={key}
            className="conn-badge"
            data-tone={tone}
            title={t(`${key}Title`)}
          >
            <Icon aria-hidden />
            {t(key).replace("{v}", value)}
          </span>
        );
      })}
    </span>
  );
}

/** CPU and memory as two thin bars with their numbers. */
export function ServerLoadBars({ load }: { load: ServerLoad }) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const percent = (value?: number) =>
    value === undefined ? "—" : `${number(Math.round(value), locale)}%`;
  const rows = [
    { key: "nodeCpu", value: load.cpu, title: undefined },
    {
      key: "nodeMemory",
      value: load.memory,
      title:
        load.memoryUsed !== undefined
          ? `${trafficBytes(load.memoryUsed, locale)} / ${trafficBytes(load.memoryTotal ?? 0, locale)}`
          : undefined,
    },
  ].filter((row) => row.value !== undefined);
  if (!rows.length)
    return <span className="text-xs text-muted-foreground">—</span>;
  return (
    <dl className="server-load">
      {rows.map(({ key, value, title }) => (
        <div key={key} title={title}>
          <dt>{t(key)}</dt>
          <dd>
            <bdi dir="ltr">{percent(value)}</bdi>
          </dd>
          <Meter value={value} label={t(key)} />
        </div>
      ))}
    </dl>
  );
}
