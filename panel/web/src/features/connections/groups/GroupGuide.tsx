import { ChevronDown, Copy, Layers3 } from "lucide-react";
import { useT } from "@/lib/i18n";

export function GroupGuide() {
  const t = useT();
  return (
    <details className="group rounded-xl border bg-muted/20 px-4">
      <summary className="flex min-h-12 cursor-pointer items-center justify-between gap-2 py-2 text-body font-semibold">
        {t("dgWhy")}
        <ChevronDown className="size-4 shrink-0 group-open:rotate-180" />
      </summary>
      <div className="grid gap-3 pb-4 text-body leading-relaxed text-muted-foreground">
        <p>{t("dgExample")}</p>
        <div className="grid gap-2 sm:grid-cols-2">
          {[
            { title: "dgNew", text: "dgLinkedHint", Icon: Layers3 },
            { title: "dgOnce", text: "dgOnceHint", Icon: Copy },
          ].map(({ title, text, Icon }) => (
            <div key={title} className="rounded-lg border bg-card p-3">
              <h3 className="mb-1 flex items-center gap-2 font-semibold text-card-foreground">
                <Icon className="size-4 text-(--primary-text)" />
                {t(title)}
              </h3>
              <p>{t(text)}</p>
            </div>
          ))}
        </div>
        <p>{t("dgHint")}</p>
      </div>
    </details>
  );
}
