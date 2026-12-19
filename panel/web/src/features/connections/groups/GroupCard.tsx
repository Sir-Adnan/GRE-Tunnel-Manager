import { Clock3, Unlink, Pencil } from "lucide-react";
import { HealthMark } from "@/components/shared";
import { Button } from "@/components/ui/button";
import { useT } from "@/lib/i18n";
import { endpoint, type Connection } from "@/lib/api";
import type { HealthView } from "@/features/operations/types";
import { healthState } from "../use-connection-tone";
import { targetStates, isOut } from "../route-line";
import { type Draft, wallTime } from "./plan";
export function GroupCard({
  name,
  members,
  health,
  open,
}: {
  name: string;
  members: Connection[];
  health?: HealthView;
  open: (name: string, mode: Draft["mode"]) => void;
}) {
  const t = useT();
  const { targets, drain_window: w } = members[0];
  const reports = members
    .filter((c) => c.enabled)
    .map((c) => targetStates(c, health));
  return (
    <section key={name} className="grid min-w-0 gap-3 rounded-xl border p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-semibold wrap-anywhere">
          <bdi>{name}</bdi>
        </h3>
        <span className="text-xs text-muted-foreground">
          {t("dgCounts")
            .replace("{n}", String(members.length))
            .replace("{m}", String(targets.length))}
        </span>
      </div>
      <div className="flex flex-wrap gap-2">
        {members.map((c) => (
          <span
            key={c.id}
            className="flex min-w-0 items-center gap-1.5 rounded-md bg-muted px-2 py-1 text-xs"
          >
            <HealthMark status={healthState(health, c.id)} />
            <bdi className="wrap-anywhere">{c.name}</bdi> ·{" "}
            <bdi dir="ltr">{c.ports}</bdi>
          </span>
        ))}
      </div>
      <div className="grid divide-y">
        {targets.map((x, index) => {
          const checks = reports
            .map((list) => list[index])
            .filter((v) => v && (v.status !== "unknown" || isOut(v)));
          const down = checks.filter(isOut).length;
          const healthy = checks.filter(
            (v) => !isOut(v) && v.status === "up",
          ).length;
          return (
            <div
              key={endpoint(x.ip, x.port)}
              className="flex flex-wrap items-center justify-between gap-1 py-2 text-xs"
            >
              <bdi dir="ltr" className="font-mono wrap-anywhere">
                {endpoint(x.ip, x.port)}
              </bdi>
              {!!checks.length && (
                <span
                  className={
                    down
                      ? "text-(--destructive-text)"
                      : healthy === checks.length
                        ? "text-(--success-text)"
                        : "text-(--warning-text)"
                  }
                >
                  {t("dgHealth")
                    .replace("{up}", String(healthy))
                    .replace("{n}", String(checks.length))}
                </span>
              )}
              <span
                className={
                  x.maintenance
                    ? "text-(--warning-text)"
                    : "text-muted-foreground"
                }
              >
                {t(
                  x.maintenance === "off"
                    ? "targetStopped"
                    : x.maintenance
                      ? "targetDraining"
                      : x.backup
                        ? "backupTarget"
                        : "primaryTarget",
                )}{" "}
                · {t("weight")} {x.weight}
              </span>
            </div>
          );
        })}
      </div>
      {w && (
        <div className="grid min-w-0 gap-1 text-xs text-(--warning-text)">
          <span className="flex flex-wrap items-center gap-2">
            <Clock3 className="size-4" />
            {t("dgSchedule")} ·{" "}
            <bdi className="wrap-anywhere" dir="ltr">
              {endpoint(targets[w.index].ip, targets[w.index].port)}
            </bdi>
          </span>
          <bdi dir="ltr" className="wrap-anywhere">
            {wallTime(w.start).replace("T", " ")} →{" "}
            {wallTime(w.end).replace("T", " ")}
          </bdi>
        </div>
      )}
      <div className="flex flex-wrap justify-end gap-2">
        <Button
          variant="ghost"
          size="sm"
          onClick={() => open(name, "dissolve")}
        >
          <Unlink />
          {t("dgDissolve")}
        </Button>
        <Button
          variant="outline"
          size="sm"
          onClick={() => open(name, w ? "cancel" : "group")}
        >
          <Pencil />
          {t(w ? "dgCancelWindow" : "edit")}
        </Button>
      </div>
    </section>
  );
}
