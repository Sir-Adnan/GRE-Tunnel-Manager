import { Check, CircleX, Clock3, Power, TriangleAlert } from "lucide-react";
import { useT } from "@/lib/i18n";
import { toneLabel, type Tone } from "@/lib/connection-tone";

const icons = {
  ok: Check,
  warn: TriangleAlert,
  problem: CircleX,
  off: Power,
  pending: Clock3,
} as const;

/** A square icon chip that names the connection's state; color is never the only cue. */
export function StatusChip({ tone }: { tone: Tone }) {
  const t = useT();
  const Icon = icons[tone];
  const label = t(toneLabel[tone]);
  return (
    <span
      className="status-chip"
      data-tone={tone}
      role="img"
      aria-label={label}
      title={label}
    >
      <Icon aria-hidden />
    </span>
  );
}
