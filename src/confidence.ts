import type { ConfidenceCategory, ConfidenceFactor } from "./types.js";

/**
 * Deterministic, explainable confidence scoring.
 *
 * The score is an evidence-strength index (0-100), NOT a probability.
 * Documented model (see docs/architecture.md):
 *
 *   base            direct evidence of the failure mode ....... +40
 *                   (indirect/weak signal only ............... +20)
 *   corroboration   each additional independent source ....... +12 (max +24)
 *   repetition      repeated occurrences of the key signal ... +4 each (max +12)
 *   temporal        corroborating events inside the window ... +10
 *                   (events exist but outside the window ..... +0)
 *   contradiction   each contradicting signal ................ -15 (max -30)
 *   missing data    each expected-but-unavailable source ..... -5  (max -15)
 *
 * Categories: >= 70 high, 45-69 moderate, < 45 low.
 */
export interface ConfidenceInput {
  direct: boolean;
  independentSources: number;
  repetitions: number;
  temporalConsistency: boolean;
  contradictions: number;
  missingSources: number;
}

export function scoreConfidence(input: ConfidenceInput): {
  score: number;
  category: ConfidenceCategory;
  explanation: string;
  factors: ConfidenceFactor[];
} {
  const factors: ConfidenceFactor[] = [];
  const add = (label: string, points: number) => {
    if (points !== 0) factors.push({ label, points });
  };

  add(input.direct ? "Direct evidence of the failure mode" : "Indirect signal only",
    input.direct ? 40 : 20);
  add(`Corroboration from ${input.independentSources} independent source(s)`,
    Math.min(Math.max(input.independentSources - 1, 0) * 12, 24));
  add(`Repeated signal (${input.repetitions} occurrence(s))`,
    Math.min(Math.max(input.repetitions - 1, 0) * 4, 12));
  add("Corroborating events align in time", input.temporalConsistency ? 10 : 0);
  add(`Contradicting evidence (${input.contradictions})`,
    -Math.min(input.contradictions * 15, 30));
  add(`Expected sources unavailable (${input.missingSources})`,
    -Math.min(input.missingSources * 5, 15));

  const score = Math.max(0, Math.min(100, factors.reduce((s, f) => s + f.points, 0)));
  const category: ConfidenceCategory = score >= 70 ? "high" : score >= 45 ? "moderate" : "low";
  const explanation =
    category === "high"
      ? "Strong, corroborated evidence from multiple signals."
      : category === "moderate"
        ? "Multiple correlated signals, but some evidence is missing or indirect."
        : "Weak or single-source evidence; treat as a hypothesis to verify.";
  return { score, category, explanation, factors };
}
