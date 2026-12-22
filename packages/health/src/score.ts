import {
  type CategoryScore,
  type ConfidenceLevel,
  HEALTH_CATEGORIES,
  type HealthConfig,
  type HealthScore,
  type SignalResult,
  type Vulnerability,
} from '@depcheck/core';
import type { HealthInput } from './input.js';
import { listSignals } from './signals.js';

export function confidenceLevel(confidence: number): ConfidenceLevel {
  if (confidence >= 0.75) return 'high';
  if (confidence >= 0.5) return 'medium';
  return confidence >= 0.25 ? 'low' : 'insufficient';
}

/** Below this share of evidence a single number would be misleading. */
const MINIMUM_CONFIDENCE = 0.2;
const round = (value: number, digits = 0): number => Number(value.toFixed(digits));

/**
 * Weighted mean of the signals that have data. Missing data does not move the
 * score in either direction; it reduces the confidence reported next to it.
 */
export function scoreHealth(input: HealthInput, config: HealthConfig): HealthScore {
  const definitions = listSignals();
  const categories = HEALTH_CATEGORIES.map((category) => {
    const signals = definitions
      .filter((d) => d.category === category)
      .flatMap((definition): SignalResult[] => {
        const weight = config.signalWeights[definition.id] ?? definition.weight;
        const outcome = weight > 0 ? definition.evaluate(input, config) : undefined;
        if (!outcome) return [];
        return [
          {
            id: definition.id,
            label: definition.label,
            weight,
            score: outcome.score === null ? null : round(outcome.score),
            explanation: outcome.explanation,
            evidence: outcome.evidence,
          },
        ];
      });
    return { category, signals };
  });
  return combine(categories, input.vulnerabilities, config);
}

/**
 * Applies other weights and caps to a finished score. Signals keep their
 * score: thresholds need the original data, and a signal that was switched off
 * when the score was made stays absent.
 */
export function reweightHealth(
  health: HealthScore,
  vulnerabilities: readonly Severe[],
  config: HealthConfig,
): HealthScore {
  const defaults = new Map(listSignals().map((d) => [d.id, d.weight]));
  const categories = health.categories.map(({ category, signals }) => ({
    category,
    signals: signals
      .map((s) => ({ ...s, weight: config.signalWeights[s.id] ?? defaults.get(s.id) ?? s.weight }))
      .filter((s) => s.weight > 0),
  }));
  return combine(categories, vulnerabilities, config);
}

type Severe = Pick<Vulnerability, 'malicious' | 'severity'>;

function combine(
  evaluated: readonly Pick<CategoryScore, 'category' | 'signals'>[],
  vulnerabilities: readonly Severe[],
  config: HealthConfig,
): HealthScore {
  const categories = evaluated.map(({ category, signals }): CategoryScore => {
    const expected = signals.reduce((total, s) => total + s.weight, 0);
    const scored = signals.filter((s) => s.score !== null);
    const available = scored.reduce((total, s) => total + s.weight, 0);
    return {
      category,
      weight: config.weights[category],
      score:
        available === 0
          ? null
          : round(scored.reduce((total, s) => total + s.score! * s.weight, 0) / available),
      confidence: expected === 0 ? 0 : round(available / expected, 2),
      signals,
    };
  });

  const weighted = categories.filter((c) => c.weight > 0);
  const totalWeight = weighted.reduce((total, c) => total + c.weight, 0);
  const confidence =
    totalWeight === 0 ? 0 : weighted.reduce((t, c) => t + c.confidence * c.weight, 0) / totalWeight;
  // A category with thin evidence should not count as much as a solid one.
  const effective = weighted
    .filter((c) => c.score !== null)
    .map((c) => ({ score: c.score!, weight: c.weight * c.confidence }));
  const effectiveWeight = effective.reduce((t, c) => t + c.weight, 0);
  let overall =
    effectiveWeight === 0 || confidence < MINIMUM_CONFIDENCE
      ? null
      : effective.reduce((t, c) => t + c.score * c.weight, 0) / effectiveWeight;

  const adjustments: HealthScore['adjustments'] = [];
  const cap = (reason: string, limit: number) => {
    if (overall !== null && overall <= limit) return;
    overall = limit;
    adjustments.push({ reason, cap: limit });
  };
  // Good marks elsewhere must not hide a serious advisory.
  if (vulnerabilities.some((v) => v.malicious)) {
    cap('Listed as malicious by an advisory database', config.caps.malicious);
  } else if (vulnerabilities.some((v) => v.severity === 'critical')) {
    cap('Affected by a critical advisory', config.caps.critical);
  } else if (vulnerabilities.some((v) => v.severity === 'high')) {
    cap('Affected by a high severity advisory', config.caps.high);
  }
  return {
    overall: overall === null ? null : round(overall),
    confidence: round(confidence, 2),
    confidenceLevel: confidenceLevel(confidence),
    categories,
    adjustments,
  };
}
