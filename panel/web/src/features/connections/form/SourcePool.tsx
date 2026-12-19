import { Network, Plus, Check } from "lucide-react";
import { Switch } from "@/components/ui/switch";
import { useT } from "@/lib/i18n";
import type { ConnectionDraft } from "./useConnectionDraft";
import { sourceProblem } from "./checks";

export function SourcePool({ draft }: { draft: ConnectionDraft }) {
  const t = useT();
  const { value, bindSuggestions, patch } = draft;
  const pool = value.snat_pool;
  const local = bindSuggestions.filter(
    (ip) => !ip.includes(":") && !ip.startsWith("127.") && ip !== "0.0.0.0",
  );
  const addresses = [...new Set([...local, ...(pool ?? [])])];
  const problem = sourceProblem(value);
  return (
    <section className="nft-memory mt-3" data-on={pool != null || undefined}>
      <label className="protect-row" htmlFor="source-pool">
        <span className="protect-icon" aria-hidden>
          <Network />
        </span>
        <span className="min-w-0 flex-1">
          <span className="block text-sm font-semibold">{t("sourcePool")}</span>
          <span className="block text-xs leading-relaxed text-muted-foreground">
            {t("sourcePoolHelp")}
          </span>
        </span>
        <Switch
          id="source-pool"
          checked={pool != null}
          onCheckedChange={(on) => patch("snat_pool", on ? [] : undefined)}
        />
      </label>
      {pool && (
        <div className="grid min-w-0 gap-3 pb-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-medium">
            {t("sourcePick")}{" "}
            <bdi dir="ltr" className="tabular-nums">
              {pool.length} / 16
            </bdi>
          </div>
          <div
            className="grid gap-2 grid-cols-[repeat(auto-fit,minmax(min(100%,11rem),1fr))]"
            role="group"
            aria-label={t("sourcePick")}
          >
            {addresses.map((ip) => {
              const active = pool.includes(ip);
              const Icon = active ? Check : Plus;
              return (
                <button
                  key={ip}
                  type="button"
                  aria-pressed={active}
                  disabled={!active && pool.length >= 16}
                  onClick={() =>
                    patch(
                      "snat_pool",
                      active ? pool.filter((a) => a !== ip) : [...pool, ip],
                    )
                  }
                  className="flex min-h-11 cursor-pointer flex-wrap items-center gap-2 rounded-lg border bg-background px-3 py-2 text-xs font-medium focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50 aria-pressed:border-primary aria-pressed:bg-primary/10 aria-pressed:text-(--primary-text)"
                >
                  <Icon className="size-4" aria-hidden />
                  <bdi dir="ltr" className="font-mono">
                    {ip}
                  </bdi>
                  {!local.includes(ip) && (
                    <span className="text-(--warning-text)">
                      {t("sourceMissing")}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
          <p
            role="status"
            className="text-xs leading-relaxed text-muted-foreground"
          >
            {problem ? t(problem) : t("sourceVerify")}
          </p>
        </div>
      )}
    </section>
  );
}
