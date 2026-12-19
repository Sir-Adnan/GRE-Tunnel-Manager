import { useState } from "react";
import { Download, Loader2, TriangleAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useT } from "@/lib/i18n";

export function ConntrackInstall({
  install,
}: {
  install: () => Promise<void>;
}) {
  const t = useT();
  const [busy, setBusy] = useState(false);
  async function repair() {
    if (busy) return;
    setBusy(true);
    try {
      await install();
    } catch {
      // The shared operation dialog reports installation failures.
    } finally {
      setBusy(false);
    }
  }
  const Icon = busy ? Loader2 : Download;
  return (
    <aside className="failover-notice flex flex-wrap items-center gap-3 rounded-xl border bg-card p-4">
      <TriangleAlert aria-hidden className="size-5 text-(--warning-text)" />
      <p className="min-w-0 flex-[1_1_18rem] text-sm leading-relaxed">
        {t("healthConntrackCliMissing")}
      </p>
      <Button variant="outline" disabled={busy} onClick={repair}>
        <Icon
          data-icon="inline-start"
          className={busy ? "motion-safe:animate-spin" : undefined}
        />
        {t(busy ? "working" : "healthInstallConntrack")}
      </Button>
    </aside>
  );
}
