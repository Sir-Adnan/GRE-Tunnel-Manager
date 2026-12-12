import { useContext } from "react";
import { Link2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { LocaleContext, useT } from "@/lib/i18n";
import { number } from "@/lib/format";
import type { Connection, Resource } from "@/lib/api";
import { defaultInner, greId } from "./model";

/** The tunnel's path, inner network, MTU, boot state and dependent forwards. */
export function GreDetails({
  resource,
  dependents,
}: {
  resource: Resource;
  dependents: Connection[];
}) {
  const t = useT();
  const locale = useContext(LocaleContext);
  const inner = resource.inner || defaultInner(greId(resource));
  return (
    <div className="gre-details">
      <code dir="ltr" className="gre-path ltr-value">
        {resource.bind ?? "?"} → {resource.remote ?? "?"}
      </code>
      <dl className="gre-facts">
        <div>
          <dt>{t("greInner")}</dt>
          <dd dir="ltr" className="ltr-value">
            {inner}/30
          </dd>
        </div>
        <div>
          <dt>{t("mtu")}</dt>
          <dd className="tabular-nums">{resource.mtu || t("default")}</dd>
        </div>
        <div>
          <dt>{t("interface")}</dt>
          <dd dir="ltr" className="ltr-value">
            {resource.interface}
          </dd>
        </div>
      </dl>
      <div className="flex flex-wrap gap-2">
        {resource.boot === "disabled" && (
          <Badge variant="outline">{t("greOffAtBoot")}</Badge>
        )}
        {resource.return_route && (
          <Badge variant="outline">{t("greReturnRouteOn")}</Badge>
        )}
        {Boolean(resource.fou_port) && (
          <Badge variant="outline">
            {t("greFouOn")} <span dir="ltr">{resource.fou_port}</span>
          </Badge>
        )}
        {dependents.length > 0 && (
          <Badge
            variant="secondary"
            title={dependents.map((c) => c.name).join(", ")}
          >
            <Link2 aria-hidden />
            {t("greDependents").replace(
              "{n}",
              number(dependents.length, locale),
            )}
          </Badge>
        )}
      </div>
    </div>
  );
}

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
