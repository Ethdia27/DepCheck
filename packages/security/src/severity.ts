import type { Severity } from '@depcheck/core';
import cvss from 'ae-cvss-calculator';

/** Qualitative rating scale shared by CVSS 3.x and 4.0. */
export function severityFromScore(score: number): Severity {
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  return score > 0 ? 'low' : 'unknown';
}

export function severityFromLabel(label: unknown): Severity | null {
  switch (String(label ?? '').toLowerCase()) {
    case 'critical':
      return 'critical';
    case 'high':
    case 'important':
      return 'high';
    case 'moderate':
    case 'medium':
      return 'medium';
    case 'low':
      return 'low';
    default:
      return null;
  }
}

const VERSIONS = [
  ['CVSS:4.0/', '4.0', cvss.Cvss4P0],
  ['CVSS:3.1/', '3.1', cvss.Cvss3P1],
  ['CVSS:3.0/', '3.0', cvss.Cvss3P0],
  ['AV:', '2.0', cvss.Cvss2],
] as const;

/** Computes the score of a vector, or null when it is malformed or incomplete. */
export function scoreVector(
  vector: string,
): { score: number; vector: string; version: string } | null {
  for (const [prefix, version, Calculator] of VERSIONS) {
    if (!vector.startsWith(prefix)) continue;
    try {
      const calculator = new Calculator(vector);
      const score = calculator.calculateScores().overall;
      if (!calculator.isBaseFullyDefined() || !Number.isFinite(score)) return null;
      return { score, vector, version };
    } catch {
      return null; // Vectors in the wild are occasionally invalid.
    }
  }
  return null;
}
