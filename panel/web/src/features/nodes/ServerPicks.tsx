import { Checkbox } from "@/components/ui/checkbox";
import { useT } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import type { Node } from "./types";

export type ServerPick = {
  node: Node;
  address?: string;
  /** Why it cannot be chosen; shown in place of the address. */
  reason?: string;
  /** A short mark at the end, such as the tunnel it already has. */
  note?: string;
};

/**
 * Servers as a list to choose from: one (a radio group) or several
 * (checkboxes). Every form that asks "which server" uses it, so a server
 * looks the same wherever it is picked.
 */
export function ServerPicks({
  name,
  label,
  servers,
  value,
  onChange,
  multiple = false,
  max = Infinity,
  className,
}: {
  /** The group's name, unique on the page. */
  name: string;
  label: string;
  servers: ServerPick[];
  value: ReadonlySet<string>;
  onChange: (next: Set<string>) => void;
  multiple?: boolean;
  /** At most this many at a time. */
  max?: number;
  className?: string;
}) {
  const t = useT();
  function pick(id: string) {
    if (!multiple) return onChange(new Set([id]));
    const next = new Set(value);
    if (!next.delete(id)) next.add(id);
    onChange(next);
  }
  return (
    <div
      className={cn("server-picks", className)}
      role={multiple ? "group" : "radiogroup"}
      aria-label={label}
    >
      {servers.map(({ node, address, reason, note }) => {
        const on = !reason && value.has(node.id);
        const off = !!reason || (multiple && !on && value.size >= max);
        return (
          <label
            key={node.id}
            className="server-pick"
            data-checked={on || undefined}
            data-disabled={off || undefined}
          >
            {multiple ? (
              <Checkbox
                checked={on}
                disabled={off}
                onCheckedChange={() => pick(node.id)}
              />
            ) : (
              <input
                type="radio"
                name={name}
                className="server-pick-radio"
                checked={on}
                disabled={off}
                onChange={() => pick(node.id)}
              />
            )}
            <span className="server-pick-text">
              <span className="server-pick-name">
                <bdi>{node.name}</bdi>
                {node.local && <small>{t("serverHere")}</small>}
              </span>
              <span className="server-pick-address">
                {reason ??
                  (address ? <bdi dir="ltr">{address}</bdi> : t("notReported"))}
              </span>
            </span>
            {note && !reason && (
              <span className="server-pick-note">{note}</span>
            )}
          </label>
        );
      })}
    </div>
  );
}
