import { Timer } from "lucide-react";
import { Switch } from "@/components/ui/switch";
import { TextField } from "@/components/shared";
import { useT } from "@/lib/i18n";
import { durationText } from "../nft-policy";
import type { ConnectionDraft } from "./useConnectionDraft";

export function TimedAffinity({ draft }: { draft: ConnectionDraft }) {
  const t = useT();
  const seconds = draft.value.sticky_seconds;
  const set = (n?: number) => draft.patch("sticky_seconds", n);
  return (
    <section className="nft-memory" data-on={seconds != null || undefined}>
      <label className="protect-row" htmlFor="nft-memory">
        <span className="protect-icon" aria-hidden>
          <Timer />
        </span>
        <span className="min-w-0 flex-1">
          <span className="block text-sm font-semibold">{t("nftMemory")}</span>
          <span className="block text-xs leading-relaxed text-muted-foreground">
            {t("nftMemoryHelp")}
          </span>
        </span>
        <Switch
          id="nft-memory"
          checked={seconds != null}
          onCheckedChange={(on) => set(on ? 1800 : undefined)}
        />
      </label>
      {seconds != null && (
        <div className="grid min-w-0 gap-3 pb-3">
          <div
            className="nft-presets"
            role="group"
            aria-label={t("nftDuration")}
          >
            {[300, 1800, 3600, 21600, 86400, 604800].map((n) => (
              <button
                key={n}
                type="button"
                aria-pressed={n === seconds}
                onClick={() => set(n)}
              >
                {durationText(n, t)}
              </button>
            ))}
          </div>
          <details>
            <summary className="cursor-pointer py-1 text-xs font-medium">
              {t("nftCustom")}
              {seconds > 0 && (
                <>
                  {" "}
                  · <bdi>{durationText(seconds, t)}</bdi>
                </>
              )}
            </summary>
            <TextField
              id="nft-ttl"
              type="number"
              label={t("nftTTLRange")}
              required
              help={t("nftCapacity")}
              min={5}
              max={604800}
              dir="ltr"
              value={seconds || ""}
              onChange={(e) => set(Number(e.target.value))}
            />
          </details>
          {draft.capability.nft_capacity && (
            <details>
              <summary className="cursor-pointer py-1 text-xs font-medium">
                {t("poolCapacity")} ·{" "}
                <bdi dir="ltr">{draft.value.sticky_capacity ?? 131072}</bdi>
              </summary>
              <div
                className="nft-presets my-2"
                role="group"
                aria-label={t("poolCapacity")}
              >
                {[8192, 32768, 65536, 131072, 262144].map((n) => (
                  <button
                    type="button"
                    key={n}
                    aria-pressed={(draft.value.sticky_capacity ?? 131072) === n}
                    onClick={() =>
                      draft.patch(
                        "sticky_capacity",
                        n === 131072 ? undefined : n,
                      )
                    }
                  >
                    {n}
                  </button>
                ))}
              </div>
              <p className="text-xs leading-relaxed text-muted-foreground">
                {t("poolCapacityHelp")}
              </p>
            </details>
          )}
          <p className="text-xs leading-relaxed text-muted-foreground">
            {t("nftRenew")}
          </p>
        </div>
      )}
    </section>
  );
}
