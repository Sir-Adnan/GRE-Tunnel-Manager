// How the lab's numbers and codes read. Units stay Latin in both languages,
// like every other measurement in the panel.
import { messages } from "@/lib/i18n/messages";
import { labGrade, type LabGrade, type LabResult } from "./lab-model";

const digits = (value: number) =>
  value >= 100
    ? value.toFixed(0)
    : value >= 10
      ? value.toFixed(1)
      : value.toFixed(2);

export const mbps = (value?: number) =>
  value === undefined ? undefined : `${digits(value)} Mbps`;
export const ms = (value?: number) =>
  value === undefined ? undefined : `${value.toFixed(value < 10 ? 1 : 0)} ms`;
/** A 0–1 share. */
export const percent = (value?: number) =>
  value === undefined ? undefined : `${Math.round(value * 100)}%`;

/** What a state or verdict is called on a badge. */
export function labStatusKey(r: LabResult): string {
  if (r.code === "cancelled") return "labState_skipped";
  return r.verdict && (r.state === "done" || r.state === "failed")
    ? `labVerdict_${r.verdict}`
    : r.state === "failed"
      ? "labVerdict_failed"
      : `labState_${r.state}`;
}

/** A scored method reads as its grade; the rest as what happened to them. */
export const labGradeKey = (r: LabResult, score?: number): string =>
  score === undefined ? labStatusKey(r) : `labGrade_${labGrade(score)}`;

export type LabTone = LabGrade | "stalled" | "dead" | "busy" | "idle";

/** The one color name of a result, used by every lab view. */
export function labTone(r: LabResult, score?: number): LabTone {
  if (score !== undefined) return labGrade(score);
  if (r.code === "cancelled") return "idle";
  if (r.state === "setup" || r.state === "measuring" || r.state === "cleanup")
    return "busy";
  if (r.state === "pending" || r.state === "skipped") return "idle";
  return r.verdict === "stalled" ? "stalled" : "dead";
}

/** Why a method has no score, in words. */
export function labReason(
  r: LabResult,
  t: (key: string) => string,
): string | undefined {
  if (r.verdict === "ok" || !r.verdict) return undefined;
  if (r.verdict === "stalled" && r.code !== "upload_failed")
    return t("labStalledHelp");
  const code = r.code ?? "";
  if (code.startsWith("responder_")) return t("labCode_responder");
  if (code === "unreachable" && r.kind === "direct")
    return t("labCode_unreachable_direct");
  for (const key of [`labCode_${code}`, `pairCode_${code}`])
    if (Object.hasOwn(messages, key)) return t(key);
  return t("labCode_other").replace("{code}", code || "unknown");
}
