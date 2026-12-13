import { Cable } from "lucide-react";
import type { ComponentProps } from "react";
import { FormSection } from "@/components/FormSection";
import { HelpTip } from "@/components/help";
import { useT } from "@/lib/i18n";
import { MtuPicker } from "./MtuPicker";

/** The MTU as its own section of a GRE form; the section's title is the label. */
export function MtuSection({
  description,
  ...picker
}: { description: string } & Omit<ComponentProps<typeof MtuPicker>, "titled">) {
  const t = useT();
  return (
    <FormSection
      icon={<Cable />}
      title={t("mtu")}
      description={description}
      action={<HelpTip label={`${t("mtu")} · ?`}>{t("mtuHelp")}</HelpTip>}
    >
      <MtuPicker titled {...picker} />
    </FormSection>
  );
}
