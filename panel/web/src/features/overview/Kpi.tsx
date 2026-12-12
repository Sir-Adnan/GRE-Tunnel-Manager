import type { ReactNode } from "react";
import type { LucideIcon } from "lucide-react";
import { cn } from "@/lib/utils";

/**
 * A dashboard figure: label, one value, a detail line and a small drawing at
 * the foot. All four keep the same lines, so values and drawings align.
 * With onClick it is a button that opens what is behind the figure.
 */
export function Kpi({
  icon: Icon,
  label,
  value,
  detail,
  tone,
  visual,
  onClick,
}: {
  icon: LucideIcon;
  label: string;
  value: ReactNode;
  detail: ReactNode;
  tone?: "alert" | "ok" | "muted";
  /** The small drawing: a trend, hour bars or one segment per service. */
  visual?: ReactNode;
  onClick?: () => void;
}) {
  const body = (
    <>
      <span className="kpi-label">
        <Icon className="size-4" />
        {label}
      </span>
      <span className="kpi-value">
        <bdi>{value}</bdi>
      </span>
      <span className="kpi-detail">{detail}</span>
      {visual && (
        <span className="kpi-visual" aria-hidden>
          {visual}
        </span>
      )}
    </>
  );
  const className = cn("kpi", tone && `is-${tone}`);
  return onClick ? (
    <button type="button" className={className} onClick={onClick}>
      {body}
    </button>
  ) : (
    <div className={className}>{body}</div>
  );
}

/** One segment per item in its state's color, worst first; shares when there are many. */
export function Segments({ tones }: { tones: readonly string[] }) {
  const order = ["problem", "warn", "pending", "ok", "off"];
  const sorted = [...tones].sort((a, b) => order.indexOf(a) - order.indexOf(b));
  const parts =
    sorted.length <= 16
      ? sorted.map((tone) => ({ tone, size: 1 }))
      : order.flatMap((tone) => {
          const size = sorted.filter((x) => x === tone).length;
          return size ? [{ tone, size }] : [];
        });
  return (
    <span className="kpi-segments">
      {parts.map(({ tone, size }, i) => (
        <i key={i} data-tone={tone} style={{ flexGrow: size }} />
      ))}
    </span>
  );
}
