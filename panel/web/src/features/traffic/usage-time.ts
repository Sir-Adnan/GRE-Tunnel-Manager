// Labels for the usage chart's columns, in the viewer's calendar and zone
// (the Persian calendar for Persian), always with Latin digits.
import type { Locale } from "@/lib/i18n";
import type { UsageRange } from "./usage-chart";

const tag = (locale: Locale) => (locale === "fa" ? "fa-IR-u-nu-latn" : "en-GB");

function format(
  locale: Locale,
  seconds: number,
  options: Intl.DateTimeFormatOptions,
) {
  return new Intl.DateTimeFormat(tag(locale), {
    hourCycle: "h23",
    ...options,
  }).format(seconds * 1000);
}
const clock = { hour: "2-digit", minute: "2-digit" } as const;
const day = { day: "numeric", month: "short" } as const;

/** The axis label under a column, or "" for the columns between labels. */
export function axisLabel(
  range: UsageRange,
  time: number,
  index: number,
  locale: Locale,
) {
  const date = new Date(time * 1000);
  if (range === "hour") return index % 3 ? "" : format(locale, time, clock);
  if (range === "day")
    return date.getHours() % 4 ? "" : format(locale, time, clock);
  if (range === "week")
    return date.getHours() < 6
      ? format(locale, time, { weekday: "short" })
      : "";
  return (29 - index) % 5 ? "" : format(locale, time, day);
}

/** The whole span of a column, for its tooltip and the table. */
export function columnLabel(
  range: UsageRange,
  time: number,
  step: number,
  locale: Locale,
) {
  if (range === "month")
    return format(locale, time, { weekday: "long", ...day });
  const span = `${format(locale, time, clock)} – ${format(locale, time + step, clock)}`;
  return range === "week"
    ? `${format(locale, time, { weekday: "long" })} · ${span}`
    : span;
}

export const momentLabel = (iso: string, locale: Locale) =>
  format(locale, Date.parse(iso) / 1000, { ...day, ...clock });

/** A day with its year only when that is not this year. */
export function dayLabel(iso: string, locale: Locale, now = Date.now()) {
  const at = Date.parse(iso);
  const year = (ms: number) => format(locale, ms / 1000, { year: "numeric" });
  return format(locale, at / 1000, {
    ...day,
    ...(year(at) !== year(now) && { year: "numeric" as const }),
  });
}

/** How long a cycle ran, in days; one without an end still runs. */
export const cycleDays = (start: string, end: string, now = Date.now()) =>
  Math.max(0, ((end ? Date.parse(end) : now) - Date.parse(start)) / 86_400_000);
