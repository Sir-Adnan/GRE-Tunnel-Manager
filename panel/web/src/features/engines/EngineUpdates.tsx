import { useContext } from "react";
import { ExternalLink, Download, RotateCcw, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { LocaleContext, useT } from "@/lib/i18n";
import { stamp } from "../health/format";
import { releaseNotes, type Release } from "./engine-model";

export function EngineUpdates({
  release: r,
  check,
  busy,
  choose,
  stale,
}: {
  release?: Release;
  check: () => void;
  busy: boolean;
  choose: (rollback: boolean) => void;
  stale: boolean;
}) {
  const locale = useContext(LocaleContext),
    t = useT();
  if (!r || stale)
    return (
      <div className="engine-stack">
        <p>{t(stale ? "engStale" : "engBefore")}</p>
        <Button variant="outline" disabled={busy} onClick={check}>
          <RefreshCw />
          {t("checkEngineUpdates")}
        </Button>
      </div>
    );
  const distribution = r.source === "distribution";
  const rows = [
    [t("installed"), r.package || r.installed || "—"],
    ["frps", r.peer_version],
    [t("latestRelease"), r.official || "—"],
    ["LTS", r.lts],
    [
      t(distribution ? "distributionCandidate" : "verifiedVersion"),
      r.supported || "—",
    ],
    [t("engChecked"), stamp(r.checked * 1000, locale)],
  ];
  return (
    <div className="engine-stack">
      <dl>
        {rows.map(([label, v]) =>
          v ? (
            <div key={label}>
              <dt>{label}</dt>
              <dd>
                <bdi>{v}</bdi>
              </dd>
            </div>
          ) : null,
        )}
      </dl>
      {(!r.official || r.error) && (
        <p role="status" className="text-destructive">
          {t(r.error && distribution ? "engRepoError" : "engineCheckFailed")}
        </p>
      )}
      {distribution && <p>{t("engApt")}</p>}
      {r.id === "frp" && <p>{t("engFrpNotes")}</p>}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <a
          className="inline-flex items-center gap-1 font-medium underline underline-offset-4"
          href={releaseNotes(r)}
          target="_blank"
          rel="noreferrer"
        >
          {t(r.official ? "engChangelog" : "officialSource")}
          <ExternalLink size={14} />
        </a>
        {r.update && (
          <Button disabled={busy} onClick={() => choose(false)}>
            <Download />
            {t("updateEngine")}
          </Button>
        )}
      </div>
      {!distribution && r.installed && (
        <div className="grid gap-2 border-t pt-3">
          <strong>{t("engRecovery")}</strong>
          {r.history ? (
            <>
              <p>
                <bdi>{r.history.previous}</bdi> ·{" "}
                <bdi>{stamp(r.history.updated * 1000, locale)}</bdi>
              </p>
              <Button
                variant="outline"
                disabled={busy}
                onClick={() => choose(true)}
              >
                <RotateCcw />
                {t("engRollback")}
              </Button>
            </>
          ) : (
            <p>{t("engNoReceipt")}</p>
          )}
        </div>
      )}
    </div>
  );
}
