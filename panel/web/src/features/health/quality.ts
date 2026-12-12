// One grade for how a path feels, from its ping, jitter and packet loss over
// the last hour. The worst of the three decides: a short ping does not make up
// for lost packets. Framework-free; unit-tested in tests/health-quality.test.mjs.
import type { HealthQuality } from "../operations/types.ts";

export type QualityGrade = "great" | "good" | "fair" | "weak";
export type QualityTrait = "ping" | "jitter" | "loss";

export const QUALITY_GRADES: QualityGrade[] = ["great", "good", "fair", "weak"];

/** The last value that still earns great, good and fair. */
export const QUALITY_LIMITS: Record<QualityTrait, [number, number, number]> = {
  ping: [80, 160, 280],
  jitter: [8, 20, 45],
  loss: [0.3, 1.5, 5],
};

function traitGrade(trait: QualityTrait, value: number): QualityGrade {
  const at = QUALITY_LIMITS[trait].findIndex((limit) => value <= limit);
  return QUALITY_GRADES[at < 0 ? 3 : at];
}

export type GradedQuality = {
  grade: QualityGrade;
  /** What keeps it from a better grade; none when it is great. */
  limit?: QualityTrait;
};

/** The grade and the trait behind it; loss is named first, then jitter. */
export function gradeQuality(
  q: Pick<HealthQuality, "ping_ms" | "jitter_ms" | "loss"> | undefined,
): GradedQuality | undefined {
  if (!q) return undefined;
  const traits: [QualityTrait, number | undefined][] = [
    ["loss", q.loss],
    ["jitter", q.jitter_ms],
    ["ping", q.ping_ms],
  ];
  let out: GradedQuality = { grade: "great" };
  for (const [trait, value] of traits) {
    if (value == null) continue;
    const grade = traitGrade(trait, value);
    if (QUALITY_GRADES.indexOf(grade) > QUALITY_GRADES.indexOf(out.grade))
      out = { grade, limit: trait };
  }
  return out;
}
