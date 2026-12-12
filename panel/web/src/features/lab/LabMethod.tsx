import { Cable, MoveRight } from "lucide-react";
import { useT } from "@/lib/i18n";
import { engineName } from "@/lib/format";
import { ENGINE_ICONS } from "@/features/reverse/icons";
import { labTransport } from "./lab-model";

/** A method's icon: the engine's own, a cable for GRE, an arrow for direct. */
export function LabMethodIcon({ candidate }: { candidate: string }) {
  const kind = candidate.split(":")[0];
  if (kind === "direct") return <MoveRight className="rtl:-scale-x-100" />;
  if (kind === "gre") return <Cable />;
  return ENGINE_ICONS[kind as keyof typeof ENGINE_ICONS];
}

/** "Backhaul · TCP mux", "GRE" or the direct path, as one unbroken name. */
export function LabMethodName({ candidate }: { candidate: string }) {
  const t = useT();
  if (candidate === "direct") return <>{t("labDirect")}</>;
  const transport = labTransport(candidate);
  return (
    <bdi dir="ltr" className="lab-method-name">
      {candidate === "gre" ? "GRE" : engineName(candidate.split(":")[0])}
      {transport && <span>{transport}</span>}
    </bdi>
  );
}
