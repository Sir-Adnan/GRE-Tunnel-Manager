import { CircleAlert, ChevronRight } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useT } from "@/lib/i18n";
import type { AttentionItem } from "@/lib/attention";
import { issueTone } from "./figures";

/** What an operator should look at first. With nothing to fix the figure above says so, and there is no card. */
export function AttentionPanel({
  items,
  navigate,
}: {
  items: AttentionItem[];
  navigate: (page: string, params?: Record<string, string>) => void;
}) {
  const t = useT();
  const open = (item: AttentionItem) =>
    item.kind === "connection"
      ? navigate("connections", { connection: item.id })
      : item.kind === "engine"
        ? navigate("components")
        : item.kind === "address"
          ? navigate("addresses", { fix: item.id })
          : item.kind === "health"
            ? navigate("health", { focus: item.id })
            : item.kind === "load"
              ? navigate("health", { tab: "server" })
              : item.kind === "line"
                ? navigate("health")
                : item.kind === "firewall"
                  ? navigate("firewall")
                  : navigate(item.id.startsWith("gre") ? "gre" : "reverse");
  if (!items.length) return null;
  return (
    <Card
      id="attention"
      tabIndex={-1}
      className="attention-card outline-none"
      data-state="alert"
    >
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <CircleAlert className="size-4 text-warning-text" />
          {t("needsAttention")}
        </CardTitle>
      </CardHeader>
      <CardContent>
        <ul className="flex flex-col gap-1">
          {items.slice(0, 6).map((item) => (
            <li key={`${item.kind}-${item.id}`}>
              <button
                type="button"
                className="attention-row"
                onClick={() => open(item)}
              >
                <span
                  className="attention-mark"
                  data-tone={issueTone(item)}
                  aria-hidden
                />
                <span className="min-w-0 flex-1 text-start">
                  <span className="block truncate font-medium">
                    {item.kind === "address" ? (
                      <bdi dir="ltr" className="font-mono">
                        {item.name}
                      </bdi>
                    ) : (
                      <bdi>{item.name}</bdi>
                    )}
                  </span>
                  <span className="block text-xs text-muted-foreground">
                    {item.kind === "engine"
                      ? t("engineMissing")
                      : item.kind === "health"
                        ? t(
                            item.detail === "down"
                              ? "attentionDown"
                              : "attentionDegraded",
                          )
                        : item.kind === "load"
                          ? t("attentionLoad").replace("{p}", item.detail)
                          : t(item.detail)}
                  </span>
                </span>
                <ChevronRight className="size-4 shrink-0 text-muted-foreground rtl:rotate-180" />
              </button>
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  );
}
