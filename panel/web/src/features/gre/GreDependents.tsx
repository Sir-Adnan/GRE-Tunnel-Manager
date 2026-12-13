import { useT } from "@/lib/i18n";
import type { Connection } from "@/lib/api";

/**
 * Forwards that use a tunnel, shown before turning it off or deleting it.
 * blocked marks a delete the engine refuses until they are changed.
 */
export function GreDependents({
  list,
  blocked = false,
}: {
  list: Connection[];
  blocked?: boolean;
}) {
  const t = useT();
  if (list.length === 0) return null;
  return (
    <div
      className="flex flex-col gap-2 text-sm"
      role={blocked ? "alert" : undefined}
    >
      <p className={blocked ? "text-destructive" : "opt-warn"}>
        {t(blocked ? "greDeleteBlocked" : "greDependentsWarn")}
      </p>
      <ul className="gre-dependents">
        {list.map((c) => (
          <li key={c.id}>
            <bdi>{c.name}</bdi> <code dir="ltr">{c.id}</code>
          </li>
        ))}
      </ul>
    </div>
  );
}
