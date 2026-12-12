import { useCountUp } from "@/lib/motion";

/** A figure that counts to its new value. Screen readers get the final value only. */
export function AnimatedNumber({
  value,
  format,
}: {
  value: number;
  format: (value: number) => string;
}) {
  const shown = useCountUp(value);
  return (
    <bdi dir="ltr" className="tabular-nums">
      <span aria-hidden>{format(shown)}</span>
      <span className="sr-only">{format(value)}</span>
    </bdi>
  );
}
