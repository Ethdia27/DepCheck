import { type HealthScore, parseConfig } from '@depcheck/core';
import { reweightHealth } from '@depcheck/health';
import { expect, it } from 'vitest';

const signal = (id: string, score: number | null) => ({
  id,
  label: id,
  score,
  weight: 1,
  explanation: '',
  evidence: [],
});
const health: HealthScore = {
  overall: 50,
  confidence: 1,
  confidenceLevel: 'high',
  adjustments: [],
  categories: [
    { category: 'security', score: 0, confidence: 1, weight: 1, signals: [signal('a', 0)] },
    {
      category: 'maintenance',
      score: 100,
      confidence: 1,
      weight: 1,
      signals: [signal('b', 100), signal('c', null)],
    },
  ],
};
const config = (input: object) => parseConfig({ health: input }).health;

it('combines existing signals with new weights', () => {
  const only = (security: number, maintenance: number) =>
    config({ weights: { security, maintenance }, signalWeights: { c: 0 } });
  expect(reweightHealth(health, [], only(1, 0)).overall).toBe(0);
  expect(reweightHealth(health, [], only(1, 3)).overall).toBe(75);
});

it('keeps confidence and caps honest', () => {
  const plain = config({ weights: { security: 0, maintenance: 1 } });
  expect(reweightHealth(health, [], plain)).toMatchObject({ overall: 100, confidence: 0.5 });
  const capped = reweightHealth(health, [{ severity: 'critical', malicious: false }], plain);
  expect(capped).toMatchObject({ overall: 30, adjustments: [{ cap: 30 }] });
});
