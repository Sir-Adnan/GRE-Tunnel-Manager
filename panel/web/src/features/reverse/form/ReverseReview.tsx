// The last look before saving: a new tunnel's settings, or only what an edit
// changes, and what the other server has to do.
import type { ReactNode } from "react";
import { ArrowLeftRight, ArrowRight, Info, RotateCcw } from "lucide-react";
import { engineName } from "@/lib/format";
import { useT } from "@/lib/i18n";
import { holdsPublicPort, targetOn, transportLabel } from "../engines";
import type { ReverseChange, ReverseValue } from "./draft";

function Note({ icon, children }: { icon: ReactNode; children: ReactNode }) {
  return (
    <p className="review-note">
      {icon}
      <span>{children}</span>
    </p>
  );
}

export function NewReview({
  value,
  name,
}: {
  value: ReverseValue;
  name: string;
}) {
  const t = useT();
  const rows: [string, string | number][] = [
    ["reverseEngine", engineName(value.engine)],
    ["transport", transportLabel(value.engine, value.transport)],
    ["protocol", t(value.protocol)],
    ["name", name],
    ["role", t(value.role === "entrance" ? "entrance" : "destinationRole")],
    ["host", value.host],
  ];
  if (holdsPublicPort(value.engine, value.role))
    rows.push(["publicPort", value.public]);
  rows.push(["controlPort", value.control]);
  if (value.wire) rows.push(["frpWire", value.wire]);
  if (value.metrics_port) rows.push(["frpMetrics", value.metrics_port]);
  if (targetOn(value.engine) === value.role)
    rows.push(["localIP", value.local_ip], ["localPort", value.local_port]);
  return (
    <div className="flex flex-col gap-4">
      <div className="review-block">
        <dl className="review-grid">
          {rows.map(([key, text]) => (
            <div key={key} className="contents">
              <dt>{t(key)}</dt>
              <dd>
                <bdi>{text}</bdi>
              </dd>
            </div>
          ))}
        </dl>
      </div>
      <Note icon={<ArrowLeftRight />}>{t("reverseReviewPeer")}</Note>
    </div>
  );
}

export function EditReview({
  changes,
  renamed,
  custom,
  moved,
}: {
  changes: ReverseChange[];
  /** The new display name, when it changes. */
  renamed?: string;
  /** Hand-made settings in the file are replaced. */
  custom?: boolean;
  /** Another engine: a new service with its own history. */
  moved: boolean;
}) {
  const t = useT();
  const text = (change: ReverseChange, value: string) =>
    change.key === "reverseEngine" ? engineName(value) : value;
  return (
    <div className="flex flex-col gap-4">
      <ul className="change-list">
        {renamed !== undefined && (
          <li>
            <span>{t("renameDisplay")}</span>
            <strong>
              <bdi>{renamed || "—"}</bdi>
            </strong>
          </li>
        )}
        {changes.map((change) => (
          <li key={change.key}>
            <span>{t(change.key)}</span>
            <strong>
              <s>
                <bdi>{text(change, change.from)}</bdi>
              </s>
              <ArrowRight aria-hidden className="rtl:rotate-180" />
              <bdi>{text(change, change.to)}</bdi>
            </strong>
          </li>
        ))}
      </ul>
      {changes.some((change) => change.shared) && (
        <Note icon={<ArrowLeftRight />}>{t("reverseChangePeer")}</Note>
      )}
      {changes.length > 0 && (
        <Note icon={<RotateCcw />}>{t("reverseChangeRestart")}</Note>
      )}
      {moved && <Note icon={<Info />}>{t("reverseChangeEngine")}</Note>}
      {custom && changes.length > 0 && (
        <Note icon={<Info />}>{t("reverseChangeCustom")}</Note>
      )}
    </div>
  );
}
