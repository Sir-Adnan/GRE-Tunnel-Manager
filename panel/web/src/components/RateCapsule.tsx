// A live speed in both directions as one capsule: received and sent in equal
// halves, each with its arrow. Every list that shows a speed beside a name
// uses it, so speeds look the same on every page (styles/rate-capsule.css).
// As a button it opens something about that speed (features/traffic/SpeedPeek).
import { useContext, type ComponentProps } from "react";
import { ArrowDown, ArrowUp } from "lucide-react";
import { Figure } from "@/components/Figure";
import { bitRate } from "@/lib/format";
import { LocaleContext, useT } from "@/lib/i18n";
import { isIdle } from "@/lib/packet-flow";
import { cn } from "@/lib/utils";

export function RateCapsule({
  received,
  sent,
  action,
  className,
  ...props
}: {
  received: number;
  sent: number;
  /** Makes it a button and says what a press does. */
  action?: string;
} & ComponentProps<"button">) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const halves = [
    { way: "in", icon: ArrowDown, name: "received", value: received },
    { way: "out", icon: ArrowUp, name: "sent", value: sent },
  ];
  const content = (
    <>
      {halves.map(({ way, icon: Icon, name, value }) => (
        <span key={way} data-way={way} data-idle={isIdle(value) || undefined}>
          <Icon aria-hidden />
          <span className="sr-only">{t(name)} </span>
          <Figure>{bitRate(value, locale)}</Figure>
        </span>
      ))}
    </>
  );
  const look = {
    className: cn("rate-capsule", className),
    "data-idle": isIdle(received + sent) || undefined,
    title: action ?? t("liveRateHelp"),
  };
  if (!action) return <span {...look}>{content}</span>;
  return (
    <button type="button" {...props} {...look}>
      {content}
      <span className="sr-only">· {action}</span>
    </button>
  );
}

/** The capsule's place where no speed is measured; readers hear nothing. */
export function EmptyCapsule({ className }: { className?: string }) {
  return (
    <span className={cn("rate-capsule", className)} data-idle aria-hidden>
      {[ArrowDown, ArrowUp].map((Icon, i) => (
        <span key={i} data-idle>
          <Icon />–
        </span>
      ))}
    </span>
  );
}
