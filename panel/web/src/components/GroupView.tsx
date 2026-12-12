// The Kind / Route switch for Health and Traffic lists (lib/group-view.ts).
import { Segmented } from "@/components/Segmented";
import { useT } from "@/lib/i18n";
import type { GroupView } from "@/lib/group-view";

export function GroupViewSwitch({
  value,
  onChange,
}: {
  value: GroupView;
  onChange: (value: GroupView) => void;
}) {
  const t = useT();
  return (
    <Segmented
      label={t("groupViewLabel")}
      value={value}
      onChange={(next) => onChange(next === "route" ? "route" : "kind")}
      options={[
        { value: "kind", label: t("groupViewKind") },
        { value: "route", label: t("groupViewRoute") },
      ]}
    />
  );
}
