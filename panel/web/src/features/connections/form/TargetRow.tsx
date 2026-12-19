// One destination of the form: its fields alone, or with several destinations
// a numbered row that opens to edit and moves by its handle or its ⋯ menu.
import { MaintenanceLabel } from "../MaintenanceLabel";
import { useContext } from "react";
import {
  ChevronDown,
  Globe,
  Loader2,
  Trash2,
  TriangleAlert,
} from "lucide-react";
import { FieldGroup } from "@/components/ui/field";
import { TextField } from "@/components/shared";
import { ActionMenu } from "@/components/ActionMenu";
import { DragHandle } from "@/components/sortable";
import { useMoveBy, useSortableItem } from "@/lib/use-sortable-item";
import { moveActions } from "@/lib/move-actions";
import { LocaleContext, useT } from "@/lib/i18n";
import { number } from "@/lib/format";
import { isHostname, targetPorts } from "@/lib/ports";
import type { Target } from "@/lib/api";
import { useMaintenanceActions } from "./use-maintenance-actions";
import { TargetNote } from "./PreflightNotes";
import type { TestTarget } from "./preflight";
import type { TargetAnswer } from "./use-preflight";

type Lookup = string[] | null | undefined;
const lookupState = (resolved: Lookup) =>
  resolved === undefined
    ? "loading"
    : resolved === null || resolved.length === 0
      ? "bad"
      : "ok";

function LookupIcon({ resolved }: { resolved: Lookup }) {
  const state = lookupState(resolved);
  return state === "loading" ? (
    <Loader2 className="size-3.5 animate-spin" aria-hidden />
  ) : state === "bad" ? (
    <TriangleAlert className="size-3.5" aria-hidden />
  ) : (
    <Globe className="size-3.5" aria-hidden />
  );
}

export function TargetRow({
  literalOnly = false,
  id,
  index,
  target,
  count,
  roles,
  canMaintain,
  canPause,
  failover,
  open,
  onOpenChange,
  portShown,
  portText,
  resolved,
  onChange,
  onRemove,
  onResolve,
  onBlurIP,
  onBlurPort,
  answers,
}: {
  literalOnly?: boolean;
  id: string;
  index: number;
  target: Target;
  count: number;
  roles: boolean;
  canMaintain: boolean;
  canPause: boolean;
  /** Primary + backup: the order is the failover priority. */
  failover: boolean;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  portShown: boolean;
  portText: string;
  resolved?: Lookup;
  onChange: (next: Target) => void;
  onRemove: () => void;
  onResolve: (host: string) => void;
  onBlurIP: (value: string) => void;
  onBlurPort: () => void;
  /** What its addresses answered when they were tried. */
  answers: { target: TestTarget; answer?: TargetAnswer }[];
}) {
  const t = useT(),
    locale = useContext(LocaleContext);
  const { setNodeRef, style, dragging, handle } = useSortableItem(id);
  const moveBy = useMoveBy();
  const actions = useMaintenanceActions(
    target,
    onChange,
    canMaintain,
    canPause,
    roles,
  );
  const host = !literalOnly && isHostname(target.ip);
  const several = count > 1;
  const name = `${t("destination")} ${number(index + 1, locale)}`;
  const address = !target.ip
    ? ""
    : !portShown
      ? target.ip
      : target.ip.includes(":")
        ? `[${target.ip}]:${targetPorts(target)}`
        : `${target.ip}:${targetPorts(target)}`;
  const fieldsId = `target-fields-${index}`;
  const fields = (
    <div id={fieldsId} className="target-body">
      <FieldGroup
        className="target-fields grid gap-3"
        data-port={portShown || undefined}
        data-weight={several || undefined}
      >
        <div className="target-host">
          <TextField
            id={`ip-${index}`}
            label={`${t("remoteAddress")}${several ? ` ${index + 1}` : ""}`}
            placeholder={
              literalOnly
                ? "198.51.100.20"
                : "198.51.100.20 · backend.example.com"
            }
            dir="ltr"
            value={target.ip}
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            onChange={(event) =>
              onChange({ ...target, ip: event.target.value.trim() })
            }
            onBlur={(event) => {
              const v = event.target.value.trim().toLowerCase();
              onBlurIP(v);
              if (isHostname(v)) onResolve(v);
            }}
            required
            maxLength={253}
          />
        </div>
        {portShown && (
          <TextField
            id={`port-${index}`}
            label={t("remotePort")}
            type="number"
            min={1}
            max={65535}
            dir="ltr"
            value={target.port}
            onChange={(event) =>
              onChange({
                ...target,
                port: Number(event.target.value),
                port_last: undefined,
              })
            }
            onBlur={onBlurPort}
            required
          />
        )}
        {several && (
          <div className="min-w-0">
            <TextField
              id={`weight-${index}`}
              label={t("weight")}
              help={t("weightHelp")}
              type="number"
              min={1}
              max={256}
              required
              dir="ltr"
              value={target.weight}
              onChange={(event) =>
                onChange({ ...target, weight: Number(event.target.value) })
              }
            />
          </div>
        )}
      </FieldGroup>
      {!portShown && (
        <p className="text-xs text-muted-foreground" dir="auto">
          {t("remotePort")}: <bdi className="tabular-nums">{portText}</bdi>
        </p>
      )}
      {host && (
        <p
          className="dns-preview"
          data-state={lookupState(resolved)}
          aria-live="polite"
        >
          <LookupIcon resolved={resolved} />
          <span className="min-w-0">
            {resolved === undefined
              ? t("dnsChecking")
              : resolved === null || resolved.length === 0
                ? t("dnsNoAddress")
                : t("dnsResolves").replace(
                    "{n}",
                    number(resolved.length, locale),
                  )}
            {resolved && resolved.length > 0 && (
              <bdi dir="ltr" className="ms-1 font-mono">
                {resolved.join(", ")}
              </bdi>
            )}
          </span>
        </p>
      )}
      <div aria-live="polite" className="preflight-notes">
        {answers.map((one) => (
          <TargetNote
            key={`${one.target.address}|${one.target.port}`}
            {...one}
            named={answers.length > 1}
          />
        ))}
      </div>
    </div>
  );
  if (!several) return <li className="target-single">{fields}</li>;
  return (
    <li
      ref={setNodeRef}
      style={style}
      className="target-row"
      data-dragging={dragging || undefined}
      data-open={open || undefined}
    >
      <div className="target-summary">
        <DragHandle handle={handle} label={target.ip || name} />
        <span className="reorder-pos" title={t("targetPriority")} aria-hidden>
          {number(index + 1, locale)}
        </span>
        <button
          type="button"
          className="target-toggle"
          aria-expanded={open}
          aria-controls={open ? fieldsId : undefined}
          aria-label={`${t("editDestination")}: ${target.ip || name}`}
          onClick={() => onOpenChange(!open)}
        >
          {failover && (
            <span
              className="target-role"
              data-primary={index === 0 || undefined}
            >
              {t(index === 0 ? "primaryTarget" : "backupTarget")}
            </span>
          )}
          <span className="target-address">
            {address ? (
              <bdi dir="ltr" className="truncate font-mono">
                {address}
              </bdi>
            ) : (
              <span className="truncate text-muted-foreground">
                {t("targetNoAddress")}
              </span>
            )}
            <span className="target-meta">
              {host && (
                <span
                  className="dns-preview"
                  data-state={lookupState(resolved)}
                >
                  <LookupIcon resolved={resolved} />
                </span>
              )}
              {target.maintenance || target.backup ? (
                <MaintenanceLabel target={target} />
              ) : (
                <>
                  {t("weight")}{" "}
                  <bdi dir="ltr" className="font-mono">
                    {target.weight}
                  </bdi>
                </>
              )}
            </span>
          </span>
          <ChevronDown className="target-chevron" aria-hidden />
        </button>
        <ActionMenu
          label={`${t("destinationActions")}: ${target.ip || name}`}
          title={target.ip || name}
          groups={[
            actions,
            moveActions(t, (delta) => moveBy?.(id, delta), index, count),
            [
              {
                id: "remove",
                label: t("removeDestination"),
                icon: <Trash2 />,
                destructive: true,
                onSelect: onRemove,
              },
            ],
          ]}
        />
      </div>
      {open && fields}
    </li>
  );
}
