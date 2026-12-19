import { useContext, useMemo, useState, useEffect } from "react";
import { toast } from "sonner";
import {
  ArrowRightLeft,
  Hourglass,
  CirclePause,
  CirclePlay,
  RefreshCw,
  TriangleAlert,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import {
  Dialog,
  DialogContent,
  DialogTitle,
  DialogHeader,
  DialogDescription,
  DialogBody,
  DialogFooter,
} from "@/components/ui/dialog";
import { LocaleContext, useT, errorMessage } from "@/lib/i18n";
import { focusContainer } from "@/lib/focus";
import { number } from "@/lib/format";
import { useOnDemand } from "../../operations/hooks";
import { stamp } from "../../health/format";
import { address } from "./analysis";
import { policyLabel } from "../nft-policy";
import { isStable, rotationPreview } from "../form/affinity";
import { scanPath, type Scan } from "./scan";
import {
  eligible,
  estimate,
  preview,
  tracked,
  type Choice,
  type Kind,
} from "./plan";
import "./actions.css";

const titles = {
  reset: "paReset",
  rehash: "paRehash",
  swap: "paSwap",
  rotate: "paRotate",
  off: "targetStopAction",
  drain: "targetDrainAction",
  resume: "targetResume",
};
const icons = {
  reset: RefreshCw,
  rehash: ArrowRightLeft,
  swap: ArrowRightLeft,
  rotate: ArrowRightLeft,
  off: CirclePause,
  drain: Hourglass,
  resume: CirclePlay,
};

function Options({
  label,
  values,
  selected,
  select,
}: {
  label: string;
  values: [string, string][];
  selected: string;
  select: (v: string) => void;
}) {
  return (
    <fieldset className="grid min-w-0 gap-2">
      <legend className="mb-2 text-sm font-medium">{label}</legend>
      <div className="pa-options">
        {values.map(([id, name]) => (
          <button
            type="button"
            key={id}
            aria-pressed={id === selected}
            onClick={() => select(id)}
          >
            {name}
          </button>
        ))}
      </div>
    </fieldset>
  );
}

export default function PoolDialog({
  choice,
  onClose,
  run,
}: {
  choice: Choice;
  onClose: () => void;
  run: (request: unknown) => Promise<void>;
}) {
  const { row, index } = choice,
    t = useT(),
    locale = useContext(LocaleContext);
  // A previous success must not cover the next warning on a small phone.
  useEffect(() => {
    toast.dismiss("pool-completed");
  }, []);
  const support = eligible(row),
    target = index ? row.targets[index - 1] : undefined;
  const [kind, setKind] = useState<Kind>(choice.kind),
    [protocol, setProtocol] = useState(row.protocol),
    [immediate, setImmediate] = useState(false),
    [minutes, setMinutes] = useState("0"),
    [swap, setSwap] = useState(row.hash_swap === 512 ? 1024 : 512);
  const [busy, setBusy] = useState(false),
    [failure, fail] = useState("");
  const reset = kind === "reset",
    reassign = choice.kind === "rehash",
    destructive = immediate || reset || kind === "off";
  const scan = useOnDemand<Scan>(scanPath(row, "active"));
  const data =
    !scan.busy && !scan.error && scan.value?.status === "ok"
      ? scan.value
      : undefined;
  const affected = tracked(row, data?.tracked, index, protocol);
  const rotate = useMemo(
    () => (kind === "swap" ? rotationPreview(row) : undefined),
    [kind, row],
  );
  const impact = useMemo(
    () => (rotate ? rotate(swap) : preview(row, kind, index, swap)),
    [row, kind, index, swap, rotate],
  );
  const share = useMemo(
    () => (kind === "rehash" ? estimate(row) : impact?.flows),
    [kind, row, impact],
  );
  const Icon = icons[kind];
  const submit = async () => {
    if (busy) return;
    setBusy(true);
    fail("");
    try {
      await run({
        action: "pool-action",
        selected: [{ id: row.id, revision: row.revision }],
        pool: {
          kind,
          index,
          ...(reset ? { protocol, all: index === 0 } : {}),
          ...(immediate ? { immediate } : {}),
          ...(kind === "swap" ? { swap } : {}),
          ...(kind === "drain" ? { minutes: Number(minutes) } : {}),
        },
      });
      onClose();
    } catch (e) {
      fail(errorMessage(e));
      setBusy(false);
    }
  };
  const formats: [string, string][] = [["rehash", t("paRandomize")]];
  if (support.rotate) formats.push(["rotate", t("paRotate")]);
  if (isStable(row.strategy)) formats.push(["swap", t("paSwap")]);
  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent
        className="sm:max-w-lg"
        closeLabel={t("close")}
        onOpenAutoFocus={focusContainer}
        showCloseButton={!busy}
      >
        <DialogHeader>
          <div className="flex items-center gap-3">
            <span className="engine-icon is-primary">
              <Icon />
            </span>
            <div className="min-w-0">
              <DialogTitle>{t(titles[choice.kind])}</DialogTitle>
              <DialogDescription className="wrap-anywhere">
                <bdi>{row.name}</bdi> ·{" "}
                <bdi dir="ltr">
                  {row.id} ·{" "}
                  {row.protocol === "both"
                    ? "TCP + UDP"
                    : row.protocol.toUpperCase()}{" "}
                  {row.ports}
                </bdi>
              </DialogDescription>
            </div>
          </div>
        </DialogHeader>
        <DialogBody>
          <fieldset
            disabled={busy}
            className="grid min-w-0 gap-4 text-body leading-relaxed"
          >
            <div className="pa-summary">
              <span>{target ? t("destination") : t("paScope")}</span>
              <bdi dir="ltr" className="font-mono font-medium wrap-anywhere">
                {target ? address(target) : row.targets.length}
              </bdi>
              <span>{t("strategy")}</span>
              <strong className="font-medium">{policyLabel(row, t)}</strong>
            </div>
            {row.destination_group && (
              <p className="text-sm text-muted-foreground">
                {t("paIndependent")}
              </p>
            )}
            {reassign && formats.length > 1 && (
              <Options
                label={t("paMethod")}
                values={formats}
                selected={kind}
                select={(k) => setKind(k as Kind)}
              />
            )}
            {kind === "swap" && (
              <label className="grid min-w-0 gap-1">
                <span className="flex flex-wrap justify-between gap-2">
                  {t("paPair")}
                  <bdi dir="ltr">
                    {((row.hash_swap ?? 0) / 20.48).toFixed(1)}% →{" "}
                    {(swap / 20.48).toFixed(1)}%
                  </bdi>
                </span>
                <input
                  type="range"
                  dir="ltr"
                  min="0"
                  max="2048"
                  step="1"
                  value={swap}
                  onChange={(e) => setSwap(Number(e.target.value))}
                  className="h-8 w-full min-w-0 accent-primary"
                />
              </label>
            )}
            {reset && row.protocol === "both" && (
              <Options
                label={t("protocol")}
                values={[
                  ["both", "TCP + UDP"],
                  ["tcp", "TCP"],
                  ["udp", "UDP"],
                ]}
                selected={protocol}
                select={setProtocol}
              />
            )}
            <p className="text-muted-foreground">{t("paHelp_" + kind)}</p>
            {kind === "drain" &&
              support.timed &&
              target &&
              (!target.port_last || target.port_last === target.port) && (
                <>
                  <Options
                    label={t("paReturn")}
                    values={[
                      ["0", t("paManual")],
                      ["15", t("nftMinutes").replace("{n}", "15")],
                      ["60", t("nftHours").replace("{n}", "1")],
                      ["120", t("nftHours").replace("{n}", "2")],
                    ]}
                    selected={minutes}
                    select={setMinutes}
                  />
                  {minutes !== "0" && (
                    <p className="text-xs leading-6 text-muted-foreground">
                      {t("paGate")}
                    </p>
                  )}
                </>
              )}
            {share != null && (
              <div className="pa-impact" role="status">
                <div className="flex items-baseline justify-between gap-3 font-semibold">
                  <span>
                    {t(kind === "rehash" ? "paEstimate" : "paChanged")}
                  </span>
                  <bdi dir="ltr" className="font-mono text-base">
                    {(100 * share).toFixed(2)}%
                  </bdi>
                </div>
                <div
                  dir="ltr"
                  className="h-1.5 overflow-hidden rounded-full bg-muted"
                >
                  <div
                    className="h-full rounded-full bg-primary"
                    style={{ width: String(share * 100) + "%" }}
                  />
                </div>
                {impact && impact.ip !== impact.flows && (
                  <span>
                    {t("affinityIPChange")} ·{" "}
                    <bdi dir="ltr">{(100 * impact.ip).toFixed(2)}%</bdi>
                  </span>
                )}
                <p className="text-xs leading-5 text-muted-foreground">
                  {t("paBasis")}
                </p>
              </div>
            )}
            {reassign && support.reset && (
              <label className="flex items-center justify-between gap-3 text-sm font-medium">
                {t("paImmediate")}
                <Switch checked={immediate} onCheckedChange={setImmediate} />
              </label>
            )}
            {reassign && !immediate && <p>{t("paGradual")}</p>}
            {destructive && row.engine === "nftables" && (
              <div className="pa-scan">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={scan.busy}
                  onClick={scan.load}
                >
                  <RefreshCw />
                  {t("paCount")}
                </Button>
                <div role="status" className="text-sm tabular-nums">
                  {scan.busy
                    ? "…"
                    : scan.error ||
                      (!scan.value ? (
                        "—"
                      ) : data ? (
                        <>
                          <bdi dir="ltr">
                            {affected == null ? "—" : number(affected, locale)}
                          </bdi>{" "}
                          · {stamp(data.time, locale)}
                        </>
                      ) : (
                        t(
                          scan.value.status === "missing"
                            ? "poolMissing"
                            : "portScan_" + scan.value.status,
                        )
                      ))}
                </div>
              </div>
            )}
            {destructive &&
              row.interface !== "any" &&
              row.interface &&
              kind !== "off" && (
                <p className="text-sm text-(--warning-text)">
                  {t("paInterface")}
                </p>
              )}
            {(immediate || reset) && !!row.sticky_seconds && (
              <p>{t("paMemory")}</p>
            )}
            {destructive && (
              <div className="pa-danger">
                <TriangleAlert className="mt-1 size-4 shrink-0" />
                <span>{t(kind === "off" ? "paBlock" : "paRisk")}</span>
              </div>
            )}
            {failure && (
              <p role="alert" className="field-error">
                {failure}
              </p>
            )}
          </fieldset>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={busy}>
            {t("cancel")}
          </Button>
          <Button
            variant={destructive ? "destructive" : "default"}
            disabled={
              busy ||
              scan.busy ||
              (kind === "swap" && swap === (row.hash_swap ?? 0))
            }
            onClick={submit}
          >
            {t(
              busy
                ? "working"
                : immediate
                  ? "paApplyReset"
                  : kind === "drain"
                    ? "paStart"
                    : kind === "off"
                      ? "paStop"
                      : kind === "swap"
                        ? "paApplySwap"
                        : titles[kind],
            )}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
