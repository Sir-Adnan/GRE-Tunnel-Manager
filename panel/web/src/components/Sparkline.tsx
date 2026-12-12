import { sparkArea, sparkPath } from "@/lib/sparkline";

/** A decorative trend line beside a reading; the reading itself carries the value for assistive tech.
 * A faint track spans the whole width, so a trend that has just started reads as the start of a chart. */
export function Sparkline({
  values,
  max,
  whole,
  samples,
  className,
}: {
  values: readonly number[];
  max?: number;
  /** A finished measurement: it spans the width instead of growing into it. */
  whole?: boolean;
  /** Readings that fill the width of a live trend (minuteSamples of its pace). */
  samples?: number;
  className?: string;
}) {
  const path = sparkPath(
    values,
    58,
    20,
    max,
    whole ? values.length : samples && Math.max(samples, values.length),
  );
  const area = sparkArea(path, 20);
  return (
    <svg
      className={className ? `sparkline ${className}` : "sparkline"}
      viewBox="0 0 58 20"
      preserveAspectRatio="none"
      aria-hidden
    >
      <line className="spark-track" x1="0" y1="19.5" x2="58" y2="19.5" />
      {area && <path className="spark-area" d={area} />}
      {path && <path className="spark-line" d={path} />}
    </svg>
  );
}
