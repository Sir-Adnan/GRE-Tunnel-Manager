import { useContext, useState } from "react";
import { Database, RotateCcw } from "lucide-react";
import { Button } from "@/components/ui/button";
import type { Connection } from "@/lib/api";
import { LocaleContext, useT } from "@/lib/i18n";
import { number } from "@/lib/format";
import { useOnDemand } from "../../operations/hooks";
import { stamp } from "../../health/format";
import { portLevel } from "../../health/pressure";

import { scanPath, type Scan } from "./scan";
export function Memory({
  row,
  run,
}: {
  row: Connection;
  run?: (req: unknown) => Promise<void>;
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { value, busy, error, load } = useOnDemand<Scan>(
    scanPath(row, "memory"),
  );
  const [state, set] = useState<"idle" | "ask" | "working" | "cleared">("idle");
  const result =
    state !== "cleared" && !error && value?.status === "ok" ? value : undefined;
  const level = result && portLevel(result.used, result.capacity);
  async function clear() {
    if (!run || state !== "ask") return;
    set("working");
    try {
      await run({
        action: "memory-clear",
        selected: [{ id: row.id, revision: row.revision }],
      });
      set("cleared");
    } catch {
      set("idle");
    }
  }
  return (
    <section className="pool-memory">
      <div className="pool-head">
        <strong className="inline-flex items-center gap-2">
          <Database className="size-4" />
          {t("poolCapacity")}
        </strong>
        <bdi dir="ltr">
          {result ? number(result.used, locale) : "â€”"} /{" "}
          {number(row.sticky_capacity ?? 131072, locale)}
        </bdi>
      </div>
      {result && level && (
        <div role="status" data-risk={level.level}>
          <span className="flow-bar" aria-hidden>
            <span style={{ inlineSize: level.percent + "%" }} />
          </span>
          <div className="pool-head mt-2">
            <strong dir="ltr">{number(level.percent, locale, 1)}%</strong>
            <time>{stamp(result.time, locale)}</time>
          </div>
          {level.level !== "normal" && (
            <p>{t(level.level === "critical" ? "poolCritical" : "poolFull")}</p>
          )}
        </div>
      )}
      {state === "cleared" && <p role="status">{t("poolCleared")}</p>}
      {error && (
        <p role="alert" className="field-error">
          {error}
        </p>
      )}
      {value && value.status !== "ok" && state !== "cleared" && (
        <p role="status">
          {t(
            value.status === "busy" ? "portScan_busy" : "poolMemoryUnavailable",
          )}
        </p>
      )}
      {state === "ask" || state === "working" ? (
        <div className="grid gap-3">
          <p className="text-(--warning-text)">
            {t("poolConfirm")}{" "}
            <bdi>
              {row.name} Â· {row.id}
            </bdi>
          </p>
          <div className="pool-head">
            <Button
              size="sm"
              variant="outline"
              disabled={state === "working"}
              onClick={() => set("idle")}
            >
              {t("cancel")}
            </Button>
            <Button
              size="sm"
              variant="destructive"
              disabled={state === "working"}
              onClick={clear}
            >
              {t("poolClearNow")}
            </Button>
          </div>
        </div>
      ) : (
        <div className="pool-head">
          <Button
            variant="outline"
            size="sm"
            disabled={busy}
            onClick={() => {
              set("idle");
              void load();
            }}
          >
            {t("poolCount")}
          </Button>
          {run && (
            <Button
              size="sm"
              variant="ghost"
              disabled={busy}
              onClick={() => set("ask")}
            >
              <RotateCcw />
              {t("poolClear")}
            </Button>
          )}
        </div>
      )}
    </section>
  );
}
