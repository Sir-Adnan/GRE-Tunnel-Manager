// What to enter on the other server of a GRE tunnel: the same number, the
// opposite side and the two addresses the other way round.
import { ArrowLeftRight } from "lucide-react";
import { CopyButton } from "@/components/CopyButton";
import { useT } from "@/lib/i18n";
import type { Resource } from "@/lib/api";
import { grePeer } from "./model";

export function GrePeer({ resource }: { resource: Resource }) {
  const t = useT();
  const rows = grePeer(resource).map(([key, value]): [string, string] => [
    t(key),
    key === "role"
      ? t(value === "iran" ? "greRoleIran" : "greRoleKharej")
      : value,
  ]);
  return (
    <section className="peer-settings" aria-labelledby="gre-peer-title">
      <header className="peer-settings-head">
        <span className="form-section-icon" aria-hidden>
          <ArrowLeftRight />
        </span>
        <div className="min-w-0 flex-1">
          <h3 id="gre-peer-title" className="form-section-title">
            {t("reversePeerTitle")}
          </h3>
          <p className="form-section-desc">{t("grePeerHelp")}</p>
        </div>
        <CopyButton
          size="sm"
          variant="default"
          text={rows.map(([key, value]) => `${key}: ${value}`).join("\n")}
          label={t("reversePeerCopy")}
        />
      </header>
      <dl className="review-grid">
        {rows.map(([key, value]) => (
          <div key={key} className="contents">
            <dt>{key}</dt>
            <dd>
              <bdi>{value}</bdi>
            </dd>
          </div>
        ))}
      </dl>
    </section>
  );
}
