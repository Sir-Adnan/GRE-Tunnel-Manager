// How often live readings are taken, on the card that shows them: "Live · 1s"
// opens the choices and pauses. It is the live scope of lib/refresh, the same
// one as in the page's refresh menu, so the Overview and Traffic share it.
import { useContext } from "react";
import { ChevronDown, Pause, Play } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { LocaleContext, useT } from "@/lib/i18n";
import {
  refreshChoices,
  resumeRefresh,
  setRefreshChoice,
  useRefresh,
} from "@/lib/refresh";

/** Below one second a network rate is noise, so it is not offered. */
const intervals = refreshChoices.live.filter(
  (choice): choice is number => typeof choice === "number",
);

export function LivePace({
  state,
  title,
}: {
  /** Why nothing is live although it is on: a message key ("liveMeasuring"). */
  state?: string;
  title?: string;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { choice } = useRefresh("live");
  const paused = choice === "off";
  const text = t(paused ? "livePaused" : (state ?? "live"));
  return (
    <DropdownMenu dir={locale === "fa" ? "rtl" : "ltr"}>
      <DropdownMenuTrigger asChild>
        <Button
          variant="outline"
          size="sm"
          className="live-pace"
          data-live={(!paused && !state) || undefined}
          title={title}
          aria-label={`${t("livePace")}: ${text}${paused ? "" : ` ${choice}s`}`}
        >
          <span className="live-dot" aria-hidden />
          {text}
          {!paused && <bdi dir="ltr">{choice}s</bdi>}
          <ChevronDown data-icon="inline-end" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="min-w-44">
        <DropdownMenuLabel>{t("livePace")}</DropdownMenuLabel>
        <DropdownMenuRadioGroup
          value={String(choice)}
          onValueChange={(value) => setRefreshChoice("live", Number(value))}
        >
          {intervals.map((seconds) => (
            <DropdownMenuRadioItem key={seconds} value={String(seconds)}>
              {seconds === 1
                ? t("liveEverySecond")
                : t("liveEvery").replace("{n}", String(seconds))}
            </DropdownMenuRadioItem>
          ))}
        </DropdownMenuRadioGroup>
        <DropdownMenuSeparator />
        <DropdownMenuItem
          onSelect={() =>
            paused ? resumeRefresh("live") : setRefreshChoice("live", "off")
          }
        >
          {paused ? <Play /> : <Pause />}
          {t(paused ? "resumeLive" : "pauseLive")}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
