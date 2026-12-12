// The short form's last card: what the settings it leaves out will be.
import { Settings2, SlidersHorizontal } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { FormSection } from "@/components/FormSection";
import type { Connection } from "@/lib/api";
import { engineName } from "@/lib/format";
import { useT } from "@/lib/i18n";

export function QuickDefaults({
  value,
  onAll,
}: {
  value: Connection;
  onAll: () => void;
}) {
  const t = useT();
  return (
    <FormSection
      icon={<SlidersHorizontal />}
      title={t("quickDefaults")}
      description={t("quickDefaultsHelp")}
    >
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline">
          {t("method")}: <bdi>{engineName(value.engine)}</bdi>
        </Badge>
        <Badge variant="outline">
          <bdi dir="ltr">{value.bind}</bdi>
        </Badge>
        <Badge variant="outline">
          {t(value.enabled ? "willStart" : "willSaveDisabled")}
        </Badge>
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="ms-auto"
          onClick={onAll}
        >
          <Settings2 data-icon="inline-start" />
          {t("quickAll")}
        </Button>
      </div>
    </FormSection>
  );
}
