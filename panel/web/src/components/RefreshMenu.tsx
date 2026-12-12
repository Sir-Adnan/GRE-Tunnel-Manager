import { useContext } from "react";
import { RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover";
import { Segmented } from "@/components/Segmented";
import { LocaleContext, useT } from "@/lib/i18n";
import { duration } from "@/features/health/format";
import {
  offeredChoices,
  refreshNow,
  refreshSeconds,
  setRefreshChoice,
  useRefresh,
  useRefreshChoices,
  type RefreshChoice,
  type RefreshScope,
} from "@/lib/refresh";
import { cn } from "@/lib/utils";

export type RefreshRow = {
  scope: RefreshScope;
  /** The server's own cadence in seconds (usage interval, monitor interval). */
  auto?: number;
  /** The server side is off, so the scope has nothing new to fetch. */
  idle?: boolean;
};

/** A compact label for a choice in the segmented control: "2s", "5m", Auto, Off. */
function choiceLabel(choice: RefreshChoice, t: (key: string) => string) {
  if (choice === "auto") return t("refreshAuto");
  if (choice === "off") return t("refreshOff");
  return <bdi dir="ltr">{choice < 60 ? `${choice}s` : `${choice / 60}m`}</bdi>;
}

function ScopeRow({ row }: { row: RefreshRow }) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { choice } = useRefresh(row.scope);
  const auto = row.auto ?? 0;
  const help =
    row.scope === "live"
      ? t("refreshScopeHelp_live")
      : row.idle
        ? t(`refreshScopeHelpIdle_${row.scope}`)
        : t(`refreshScopeHelp_${row.scope}`).replace(
            "{t}",
            duration(auto, locale),
          );
  return (
    <div className="refresh-row">
      <p className="text-sm font-medium">{t(`refreshScope_${row.scope}`)}</p>
      <Segmented
        label={t(`refreshScope_${row.scope}`)}
        value={String(choice)}
        onChange={(value) =>
          setRefreshChoice(
            row.scope,
            value === "auto" || value === "off" ? value : Number(value),
          )
        }
        options={offeredChoices(row.scope, auto).map((value) => ({
          value: String(value),
          label: choiceLabel(value, t),
        }))}
      />
      <p className="text-xs leading-5 text-muted-foreground">{help}</p>
    </div>
  );
}

/** What the trigger says: the single scope's pace, or whether anything is off. */
function useSummary(rows: readonly RefreshRow[]) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const all = useRefreshChoices();
  const choices = rows.map((row) => all[row.scope]);
  const off = choices.every((choice) => choice === "off");
  if (off) return { text: t("refreshPaused"), off };
  if (rows.length > 1) return { text: t("refreshMenu"), off };
  const seconds = refreshSeconds(choices[0], rows[0].auto ?? 0);
  return {
    text:
      choices[0] === "auto" || !seconds
        ? `${t("refreshMenu")} · ${t("refreshAuto")}`
        : t("refreshEvery").replace("{t}", duration(seconds, locale)),
    off,
  };
}

/**
 * One place to choose how often a page refreshes and to refresh it now. The
 * choices are shared: the dashboard, Traffic and Health use the same scopes.
 */
export function RefreshMenu({
  rows,
  onRefresh,
  busy = false,
  align = "end",
  className,
}: {
  rows: readonly RefreshRow[];
  /** Extra work for Refresh now, beside restarting the scopes' pollers. */
  onRefresh?: () => unknown;
  busy?: boolean;
  /** Where the menu opens: "start" when the button leads a row, "end" in a page header. */
  align?: "start" | "end";
  className?: string;
}) {
  const t = useT();
  const summary = useSummary(rows);
  return (
    <Popover>
      <PopoverTrigger asChild>
        <Button
          variant="outline"
          className={cn("refresh-trigger", className)}
          data-off={summary.off ? "" : undefined}
          aria-label={
            summary.text.startsWith(t("refreshMenu"))
              ? undefined
              : `${t("refreshMenu")}: ${summary.text}`
          }
        >
          <RefreshCw
            data-icon="inline-start"
            className={busy ? "animate-spin" : undefined}
          />
          <span className="truncate">{summary.text}</span>
        </Button>
      </PopoverTrigger>
      <PopoverContent align={align} className="refresh-menu">
        <div className="flex flex-col gap-1">
          <p className="text-sm font-semibold">{t("refreshMenu")}</p>
          <p className="text-xs leading-5 text-muted-foreground">
            {t("refreshMenuHelp")}
          </p>
        </div>
        {rows.map((row) => (
          <ScopeRow key={row.scope} row={row} />
        ))}
        <Button
          variant="secondary"
          disabled={busy}
          onClick={() => {
            for (const row of rows) refreshNow(row.scope);
            void onRefresh?.();
          }}
        >
          <RefreshCw
            data-icon="inline-start"
            className={busy ? "animate-spin" : undefined}
          />
          {t("refreshNow")}
        </Button>
      </PopoverContent>
    </Popover>
  );
}
