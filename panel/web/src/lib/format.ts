import type { Locale } from "./i18n";

export function number(
  value: number,
  locale: Locale,
  maximumFractionDigits = 0,
) {
  return new Intl.NumberFormat(locale === "fa" ? "fa-IR-u-nu-latn" : "en-US", {
    maximumFractionDigits,
  }).format(value);
}

export function trafficBytes(value: number, locale: Locale) {
  const unit =
    value > 0 ? Math.min(Math.floor(Math.log(value) / Math.log(1024)), 4) : 0;
  return `${number(value / 1024 ** unit, locale, 1)} ${["B", "KiB", "MiB", "GiB", "TiB"][unit]}`;
}

/** A byte rate as bits per second (network convention). */
export function bitRate(bytes: number | null | undefined, locale: Locale) {
  if (bytes == null) return "—";
  const bits = Math.max(0, bytes) * 8;
  const unit = bits >= 1e9 ? 1e9 : bits >= 1e6 ? 1e6 : bits >= 1e3 ? 1e3 : 1;
  return `${number(bits / unit, locale, 1)} ${unit === 1e9 ? "Gbps" : unit === 1e6 ? "Mbps" : unit === 1e3 ? "Kbps" : "bps"}`;
}

export function engineName(engine: string) {
  return (
    (
      {
        haproxy: "HAProxy",
        realm: "Realm",
        nftables: "nftables",
        iptables: "iptables",
        gre: "GRE",
        frp: "FRP",
        rathole: "rathole",
        backhaul: "Backhaul",
        gost: "GOST",
      } as Record<string, string>
    )[engine] || engine
  );
}

export function uptime(value: string, locale: Locale) {
  const matches = [...value.matchAll(/(\d+(?:\.\d+)?)(h|m|s)/g)];
  if (!matches.length) return value || "—";
  const labels =
    locale === "fa"
      ? { h: "ساعت", m: "دقیقه", s: "ثانیه" }
      : { h: "h", m: "m", s: "s" };
  const parts = matches.filter(([, v]) => Number(v) > 0).slice(0, 2);
  return (parts.length ? parts : matches.slice(-1))
    .map(
      ([, v, unit]) =>
        `${number(Number(v), locale)} ${labels[unit as keyof typeof labels]}`,
    )
    .join(" · ");
}

/** "ip:port", with IPv6 in brackets, as typed into a client or `nc`. */
export function endpointText(ip: string, port: number) {
  return `${ip.includes(":") ? `[${ip}]` : ip}:${port}`;
}

/** An amount in the panel's free-text currency: whole units when large, cents when small. */
export function money(
  amount: number,
  currency: string | undefined,
  locale: Locale,
) {
  return `${number(amount, locale, amount >= 1000 ? 0 : 2)}${currency ? ` ${currency}` : ""}`;
}
