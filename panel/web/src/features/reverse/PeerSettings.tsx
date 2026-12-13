import { ArrowLeftRight } from "lucide-react";
import { CopyButton } from "@/components/CopyButton";
import { useT } from "@/lib/i18n";
import { engineName } from "@/lib/format";
import { peerCode } from "./peer-code";
import { peerSettings, peerSetsTarget, type ReverseDraft } from "./engines";

/**
 * The values the other server needs, shown before saving: the opposite role
 * and everything both ends share. One copy button carries them all (token
 * included) to wherever the operator sets up the other side.
 */
export function PeerSettings({
  draft,
}: {
  draft: ReverseDraft & { name?: string };
}) {
  const t = useT();
  const rows = peerSettings(draft).map(([key, value]): [string, string] => {
    if (key === "method") return [key, engineName(value)];
    if (key === "role")
      return [key, t(value === "entrance" ? "entrance" : "destinationRole")];
    if (key === "protocol") return [key, t(value)];
    if (key === "mux") return [key, t(value === "on" ? "on" : "off")];
    return [key, value];
  });
  const target = peerSetsTarget(draft.engine, draft.role);
  const unknown =
    draft.role === "destination" && draft.unknown?.includes("public");
  const text = [
    ...rows.map(([key, value]) => `${t(key)}: ${value}`),
    ...(target ? [t("reversePeerTarget")] : []),
  ].join("\n");
  return (
    <section className="peer-settings" aria-labelledby="peer-settings-title">
      <header className="peer-settings-head">
        <span className="form-section-icon" aria-hidden>
          <ArrowLeftRight />
        </span>
        <div className="min-w-0 flex-1">
          <h3 id="peer-settings-title" className="form-section-title">
            {t("reversePeerTitle")}
          </h3>
          <p className="form-section-desc">{t("reversePeerHelp")}</p>
        </div>
        <CopyButton
          size="sm"
          variant="default"
          text={peerCode(draft)}
          label={t("peerCodeCopy")}
        />
      </header>
      <p className="peer-settings-tip">{t("peerCodeHelp")}</p>
      <dl className="review-grid">
        {rows.map(([key, value]) => (
          <div key={key} className="contents">
            <dt>{t(key)}</dt>
            <dd>
              {key === "token" ? (
                <span aria-label={t("token")}>••••••••</span>
              ) : (
                <bdi>{value}</bdi>
              )}
            </dd>
          </div>
        ))}
      </dl>
      <CopyButton
        size="sm"
        variant="ghost"
        className="self-start"
        text={text}
        label={t("reversePeerCopy")}
      />
      {(target || unknown) && (
        <ul className="peer-settings-notes">
          {target && <li>{t("reversePeerTarget")}</li>}
          {unknown && <li>{t("reversePeerPublic")}</li>}
        </ul>
      )}
    </section>
  );
}
