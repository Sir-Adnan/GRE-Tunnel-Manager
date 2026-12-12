// One connection's last minute, opened from its live speed wherever that is
// shown: both directions now, their mean and peak, and the chart of the
// Traffic page. It stands beside the speed on larger screens and rises as a
// bottom sheet on phones. It draws readings the page already has, so opening
// it asks the server for nothing.
import { useContext, useState, type ReactElement } from "react";
import { ArrowDown, ArrowUp, ChartNoAxesColumn } from "lucide-react";
import { Figure } from "@/components/Figure";
import { LivePace } from "@/components/LivePace";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover";
import { useIsMobile } from "@/hooks/use-mobile";
import { focusContainer } from "@/lib/focus";
import { bitRate } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { usePanelRoute } from "@/lib/use-panel-route";
import { LiveChart } from "./LiveChart";
import { average, peak } from "./live-chart";
import { useLive } from "./use-live";

function SpeedFigures({ id }: { id: string }) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { history } = useLive();
  const { received, sent } = history[id] ?? { received: [], sent: [] };
  return (
    <>
      <dl className="speed-figures">
        {(
          [
            ["received", received, ArrowDown],
            ["sent", sent, ArrowUp],
          ] as const
        ).map(([key, values, Icon]) => (
          <div key={key} data-dir={key}>
            <dt>
              <Icon aria-hidden />
              {t(key)}
            </dt>
            <dd>
              <Figure>{bitRate(values.at(-1), locale)}</Figure>
            </dd>
            <dd className="speed-facts">
              <span>
                {t("latMean")} <bdi>{bitRate(average(values), locale)}</bdi>
              </span>
              <span>
                {t("latPeak")} <bdi>{bitRate(peak(values), locale)}</bdi>
              </span>
            </dd>
          </div>
        ))}
      </dl>
      <LiveChart received={received} sent={sent} />
    </>
  );
}

export function SpeedPeek({
  id,
  name,
  children,
}: {
  id: string;
  /** The connection's name, the heading of what opens. */
  name: string;
  /** The speed itself, as a button. */
  children: ReactElement;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const mobile = useIsMobile();
  const { navigate } = usePanelRoute();
  const [open, setOpen] = useState(false);
  const usage = (
    <Button
      variant="outline"
      size={mobile ? "default" : "sm"}
      onClick={() => {
        setOpen(false);
        navigate("traffic", { tab: "details", resource: id });
      }}
    >
      <ChartNoAxesColumn data-icon="inline-start" />
      {t("speedUsage")}
    </Button>
  );
  const dir = locale === "fa" ? "rtl" : "ltr";
  if (mobile)
    return (
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogTrigger asChild>{children}</DialogTrigger>
        <DialogContent
          closeLabel={t("close")}
          className="action-sheet speed-peek"
          dir={dir}
          onOpenAutoFocus={focusContainer}
        >
          <DialogHeader>
            <DialogTitle className="truncate">
              <bdi>{name}</bdi>
            </DialogTitle>
            <DialogDescription>{t("speedMinute")}</DialogDescription>
          </DialogHeader>
          <SpeedFigures id={id} />
          {usage}
        </DialogContent>
      </Dialog>
    );
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>{children}</PopoverTrigger>
      <PopoverContent
        className="speed-peek"
        dir={dir}
        collisionPadding={16}
        onOpenAutoFocus={focusContainer}
        aria-label={`${name}: ${t("speedMinute")}`}
      >
        <header>
          <div className="min-w-0">
            <p className="truncate font-medium">
              <bdi>{name}</bdi>
            </p>
            <p className="text-xs text-muted-foreground">{t("speedMinute")}</p>
          </div>
          <LivePace />
        </header>
        <SpeedFigures id={id} />
        {usage}
      </PopoverContent>
    </Popover>
  );
}
