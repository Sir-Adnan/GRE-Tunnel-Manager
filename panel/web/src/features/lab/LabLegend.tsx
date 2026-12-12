import { useT } from "@/lib/i18n";
import { LAB_GRADES } from "./lab-model";

/** What the ring's number and the colors mean, beside the results they explain. */
export function LabLegend() {
  const t = useT();
  return (
    <div className="lab-legend">
      <p>{t("labLegendScore")}</p>
      <ul aria-label={t("labLegend")}>
        {LAB_GRADES.map(({ grade, from }, i) => (
          <li key={grade} data-tone={grade}>
            {t(`labGrade_${grade}`)}
            <bdi dir="ltr">
              {i === 0
                ? `${from}+`
                : from
                  ? `${from}–${LAB_GRADES[i - 1].from - 1}`
                  : `<${LAB_GRADES[i - 1].from}`}
            </bdi>
          </li>
        ))}
        <li data-tone="stalled">{t("labVerdict_stalled")}</li>
        <li data-tone="dead">{t("labVerdict_unreachable")}</li>
      </ul>
    </div>
  );
}
