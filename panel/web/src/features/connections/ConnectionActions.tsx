import {
  Pencil,
  Trash2,
  FileText,
  Code2,
  Info,
  Stethoscope,
  CopyPlus,
  Shuffle,
  RotateCcw,
} from "lucide-react";
import { PoolActions } from "./pool/actions";
import { eligible } from "./pool/plan";
import { useState, useContext } from "react";
import { DiagnoseDialog } from "@/features/diagnose/DiagnoseDialog";
import { ActionMenu } from "@/components/ActionMenu";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import { ActionButton } from "@/components/help";
import type { Connection } from "@/lib/api";
import { useT } from "@/lib/i18n";

/** The on/off switch, named for its connection. */
export function ConnectionSwitch({
  row,
  busy,
  onToggle,
}: {
  row: Connection;
  busy: boolean;
  onToggle: () => void;
}) {
  const t = useT();
  const label = `${t(row.enabled ? "disable" : "enable")} ${row.name}`;
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span className="inline-flex min-h-9 items-center px-1.5">
          <Switch
            size="sm"
            aria-label={label}
            checked={row.enabled}
            disabled={busy}
            onCheckedChange={onToggle}
          />
        </span>
      </TooltipTrigger>
      <TooltipContent>{label}</TooltipContent>
    </Tooltip>
  );
}

/** Row actions: the switch, edit, and everything else in one menu (a sheet on phones). */
export function ConnectionActions({
  row,
  busy,
  onConfig,
  onDetails,
  onEdit,
  onDuplicate,
  onDelete,
  onToggle,
  run,
  bar = false,
  menuOpen,
  onMenuOpenChange,
}: {
  row: Connection;
  busy: boolean;
  onConfig: () => void;
  onDetails: () => void;
  onEdit: (c: Connection) => void;
  onDuplicate?: (c: Connection) => void;
  onDelete: () => void;
  onToggle: () => void;
  run: (r: unknown) => Promise<void>;
  /**
   * The phone card's form: named buttons that share the width. The switch
   * has its own place in the card's header.
   */
  bar?: boolean;
  /** Lets a card swipe open this row's menu. */
  menuOpen?: boolean;
  onMenuOpenChange?: (open: boolean) => void;
}) {
  const t = useT();
  const choose = useContext(PoolActions),
    support = eligible(row);
  const [diagnosing, setDiagnosing] = useState(false);
  return (
    <div
      className={bar ? "card-actions" : "row-actions"}
      role="group"
      aria-label={`${t("actions")} ${row.name}`}
    >
      {bar ? (
        <>
          <Button
            variant="ghost"
            disabled={busy}
            aria-label={`${t("edit")} ${row.name}`}
            onClick={() => onEdit(row)}
          >
            <Pencil data-icon="inline-start" />
            {t("edit")}
          </Button>
          <Button
            variant="ghost"
            aria-label={`${t("connectionDetails")} ${row.name}`}
            onClick={onDetails}
          >
            <Info data-icon="inline-start" />
            {t("detailsShort")}
          </Button>
        </>
      ) : (
        <>
          <ConnectionSwitch row={row} busy={busy} onToggle={onToggle} />
          <ActionButton
            variant="ghost"
            size="icon"
            label={`${t("edit")} ${row.name}`}
            disabled={busy}
            onClick={() => onEdit(row)}
          >
            <Pencil />
          </ActionButton>
        </>
      )}
      <ActionMenu
        label={`${t("moreActions")} ${row.name}`}
        title={row.name}
        disabled={busy}
        open={menuOpen}
        onOpenChange={onMenuOpenChange}
        groups={[
          [
            {
              id: "details",
              label: t("connectionDetails"),
              icon: <Info />,
              onSelect: onDetails,
            },
            {
              id: "config",
              label: t("viewConfig"),
              icon: <Code2 />,
              onSelect: onConfig,
            },
            ...(onDuplicate
              ? [
                  {
                    id: "duplicate",
                    label: t("duplicate"),
                    icon: <CopyPlus />,
                    onSelect: () => onDuplicate(row),
                  },
                ]
              : []),
            {
              id: "diagnose",
              label: t("diagOpen"),
              icon: <Stethoscope />,
              onSelect: () => setDiagnosing(true),
            },
            ...(["realm", "haproxy"].includes(row.engine)
              ? [
                  {
                    id: "logs",
                    label: t("logs"),
                    icon: <FileText />,
                    onSelect: () =>
                      void run({
                        action: "logs",
                        service: `gtm-${row.id}`,
                      }).catch(() => {}),
                  },
                ]
              : []),
          ],
          [
            ...(choose && support.rehash
              ? [
                  {
                    id: "rehash",
                    label: t("paRehash"),
                    icon: <Shuffle />,
                    onSelect: () => choose({ row, index: 0, kind: "rehash" }),
                  },
                ]
              : []),
            ...(choose && support.reset
              ? [
                  {
                    id: "reset",
                    label: t("paReset"),
                    icon: <RotateCcw />,
                    onSelect: () => choose({ row, index: 0, kind: "reset" }),
                  },
                ]
              : []),
          ],
          [
            {
              id: "delete",
              label: t("delete"),
              icon: <Trash2 />,
              onSelect: onDelete,
              destructive: true,
            },
          ],
        ]}
      />
      <DiagnoseDialog
        key={String(diagnosing)}
        owner={diagnosing ? row.id : undefined}
        name={row.name}
        onClose={() => setDiagnosing(false)}
      />
    </div>
  );
}
