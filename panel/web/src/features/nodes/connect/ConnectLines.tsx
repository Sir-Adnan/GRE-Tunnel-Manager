import { useT } from "@/lib/i18n";
import { engineName } from "@/lib/format";
import { transportLabel } from "@/features/reverse/engines";
import type { ConnectLine, ConnectPlan } from "./connect-model";

/** The tunnels one press will make, with the ID or the ports of each. */
export function ConnectLines({
  plan,
  lines,
}: {
  plan: ConnectPlan;
  lines: ConnectLine[];
}) {
  const t = useT();
  return (
    <div className="flex flex-col gap-2">
      <span className="text-sm font-medium">{t("hubConnectList")}</span>
      <ul className="connect-lines">
        {lines.map((line) => (
          <li key={line.exit.node.id}>
            <span className="min-w-0 truncate">
              <bdi>{line.exit.node.name}</bdi>
            </span>
            {line.greID ? (
              <bdi dir="ltr" className="connect-line-facts">
                GRE {line.greID} · {plan.address} ⇄ {line.exit.address}
              </bdi>
            ) : (
              <span className="connect-line-facts">
                <bdi dir="ltr">
                  {engineName(plan.kind)}{" "}
                  {transportLabel(plan.kind, plan.transport)}
                </bdi>
                <span>
                  {t("connectUsers")} <bdi dir="ltr">{line.public}</bdi>
                </span>
                <span>
                  {t("connectLink")} <bdi dir="ltr">{line.control}</bdi>
                </span>
              </span>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}
