import { useState } from "react";
import { Plus, Clock3, SlidersHorizontal } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Choice, TextField } from "@/components/shared";
import { Switch } from "@/components/ui/switch";
import { SortableArea } from "@/components/sortable";
import { endpoint, type Connection, type Target } from "@/lib/api";
import { useT } from "@/lib/i18n";
import { TargetRow } from "../form/TargetRow";
import { addressKey } from "../form/affinity";
import { bulk, wallTime, type Draft } from "./plan";

export function GroupTargets({
  draft,
  change,
  rows,
}: {
  draft: Draft;
  change: (patch: Partial<Draft>) => void;
  rows: Connection[];
}) {
  const t = useT(),
    { targets, window: w } = draft;
  const [opened, setOpened] = useState<number>();
  const [port, setPort] = useState(String(targets[0]?.port ?? 443));
  const ids = targets.map((_, i) => "group-" + i);
  const set = (next: Target[]) => {
    const slot = w ? next.indexOf(targets[w.index]) : -1;
    change({
      targets: next,
      window: w
        ? {
            ...w,
            index:
              slot >= 0 ? slot : next.length === targets.length ? w.index : -1,
          }
        : undefined,
    });
  };
  const copyable = rows.filter(
    (c) =>
      c.targets.length > 1 &&
      c.targets.every((v) => !v.port_last && !!addressKey(v.ip)),
  );
  function schedule() {
    const start = (Math.floor(Date.now() / 60000) + 15) * 60;
    change({
      window: w
        ? undefined
        : {
            index: Math.max(
              0,
              targets.findIndex((x) => !x.maintenance),
            ),
            start,
            end: start + 3600,
          },
    });
  }
  return (
    <div className="grid min-w-0 gap-4">
      <details className="advanced-block">
        <summary>
          <span className="form-section-icon">
            <SlidersHorizontal />
          </span>
          {t("dgPresets")}
        </summary>
        <div className="grid min-w-0 gap-3">
          {copyable.length > 0 && (
            <Choice
              id="group-copy"
              label={t("dgCopy")}
              value=""
              choices={[
                { value: "", label: t("dgChooseCopy") },
                ...copyable.map((c) => ({
                  value: c.id,
                  label: c.name + " · " + c.ports,
                })),
              ]}
              onChange={(id) => {
                const row = rows.find((c) => c.id === id);
                if (row) {
                  set(row.targets.map((v) => ({ ...v })));
                  setOpened(undefined);
                }
              }}
            />
          )}
          <div className="flex flex-wrap gap-2">
            <Button
              size="sm"
              variant="outline"
              onClick={() => set(bulk(targets, "equal"))}
            >
              {t("dgEqual")}
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={targets.length < 2}
              onClick={() => set(bulk(targets, "reserve"))}
            >
              {t("dgBackup")}
            </Button>
          </div>
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-0 flex-1">
              <TextField
                id="group-port"
                dir="ltr"
                type="number"
                label={t("remotePort")}
                value={port}
                onChange={(e) => setPort(e.target.value)}
              />
            </div>
            <Button
              variant="outline"
              disabled={
                !Number.isInteger(Number(port)) ||
                Number(port) < 1 ||
                Number(port) > 65535
              }
              onClick={() => set(bulk(targets, "port", Number(port)))}
            >
              {t("dgPortAll")}
            </Button>
          </div>
        </div>
      </details>
      <p className="field-hint">{t("dgTargetsHint")}</p>
      <SortableArea
        ids={ids}
        pressToDrag={false}
        onMove={(next) => {
          set(next.map((id) => targets[ids.indexOf(id)]));
          setOpened(undefined);
        }}
      >
        <ol
          className="target-list"
          data-several={targets.length > 1 || undefined}
        >
          {targets.map((v, i) => (
            <TargetRow
              literalOnly
              key={ids[i]}
              id={ids[i]}
              index={i}
              count={targets.length}
              target={v}
              canMaintain={targets.length > 1}
              canPause
              roles={targets.length > 1}
              failover={false}
              open={opened === i || !v.ip}
              onOpenChange={(open) => setOpened(open ? i : undefined)}
              portShown
              portText=""
              answers={[]}
              onResolve={() => {}}
              onBlurIP={() => {}}
              onBlurPort={() => {}}
              onChange={(next) =>
                set(targets.map((item, j) => (j === i ? next : item)))
              }
              onRemove={() => {
                set(targets.filter((_, j) => j !== i));
                setOpened(undefined);
              }}
            />
          ))}
        </ol>
      </SortableArea>
      {targets.length < 32 && (
        <Button
          variant="outline"
          className="justify-self-start"
          onClick={() => {
            setOpened(targets.length);
            set([
              ...targets,
              { ip: "", port: targets[0]?.port || 443, weight: 1 },
            ]);
          }}
        >
          <Plus />
          {t("addTarget")}
        </Button>
      )}
      {draft.mode === "group" && (
        <section className="nft-memory" data-on={w ? true : undefined}>
          <label className="protect-row" htmlFor="group-schedule">
            <span className="protect-icon">
              <Clock3 />
            </span>
            <span className="min-w-0 flex-1">
              <strong className="block text-sm">{t("dgSchedule")}</strong>
              <span className="block text-xs leading-relaxed text-muted-foreground">
                {t("dgScheduleHint")}
              </span>
            </span>
            <Switch
              id="group-schedule"
              checked={!!w}
              onCheckedChange={schedule}
            />
          </label>
          {w && (
            <div className="grid min-w-0 gap-3 pb-3">
              <Choice
                id="group-endpoint"
                value={String(w.index)}
                label={t("destination")}
                choices={[
                  { value: "-1", label: t("destination"), disabled: true },
                  ...targets.map((x, i) => ({
                    value: String(i),
                    label: endpoint(x.ip, x.port),
                    disabled: !!x.maintenance,
                  })),
                ]}
                onChange={(next) =>
                  change({ window: { ...w, index: Number(next) } })
                }
              />
              <div className="grid min-w-0 gap-3 sm:grid-cols-2">
                {(["start", "end"] as const).map((key) => (
                  <TextField
                    key={key}
                    id={"group-" + key}
                    label={t(key === "start" ? "dgStart" : "dgEnd")}
                    type="datetime-local"
                    dir="ltr"
                    value={wallTime(w[key])}
                    onChange={(e) =>
                      change({
                        window: {
                          ...w,
                          [key]: new Date(e.target.value).getTime() / 1000,
                        },
                      })
                    }
                  />
                ))}
              </div>
              <p className="field-hint">
                {t("dgTime")} ·{" "}
                <bdi>{Intl.DateTimeFormat().resolvedOptions().timeZone}</bdi>
              </p>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
