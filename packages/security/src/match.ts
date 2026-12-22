import { type Ecosystem, getEcosystem, inInterval, parseIntervals } from '@depcheck/core';
import type { Advisory, AffectedInterval } from './advisory.js';

/** Decides whether a version is affected, using the ecosystem's own ordering. */
export function isAffected(
  ecosystem: Ecosystem,
  version: string,
  advisory: Pick<Advisory, 'intervals' | 'versions'>,
): boolean {
  const { versioning } = getEcosystem(ecosystem);
  if (advisory.versions.includes(version)) return true;
  // Without a valid version there is nothing to compare; do not guess.
  if (!versioning.isValid(version)) return false;
  return (
    advisory.intervals.some((i) => inInterval(version, i, versioning.compare)) ||
    advisory.versions.some((v) => versioning.compare(v, version) === 0)
  );
}

export function formatInterval(interval: AffectedInterval): string {
  const { lower, upper } = interval;
  if (lower !== null && lower === upper) return `= ${lower}`;
  const parts = [
    ...(lower === null ? [] : [`${interval.lowerInclusive ? '>=' : '>'} ${lower}`]),
    ...(upper === null ? [] : [`${interval.upperInclusive ? '<=' : '<'} ${upper}`]),
  ];
  return parts.join(', ') || 'all versions';
}

/** Published fixes newer than `version`, ascending. */
export function fixesAfter(ecosystem: Ecosystem, version: string, advisory: Advisory): string[] {
  const { versioning } = getEcosystem(ecosystem);
  return [
    ...new Set(
      advisory.intervals.flatMap((i) =>
        i.fixed && i.upper !== null && versioning.compare(i.upper, version) > 0 ? [i.upper] : [],
      ),
    ),
  ].sort(versioning.compare);
}

/**
 * Parses comparator ranges as used by npm audit and GitHub: `>= 1.0, < 1.5`,
 * `<4.17.21`, `>=1.0.0 <2.0.0 || =3.0.0`, `*`. Null when not understood.
 */
export function parseComparatorRange(
  text: string,
  fixedVersion?: string | null,
): AffectedInterval[] | null {
  const intervals: AffectedInterval[] = [];
  for (const alternative of text.split('||')) {
    const interval: AffectedInterval = {
      lower: null,
      lowerInclusive: false,
      upper: null,
      upperInclusive: false,
      fixed: false,
    };
    const clause = alternative.trim();
    if (clause !== '' && clause !== '*') {
      const comparators = [...clause.matchAll(/(>=|<=|>|<|=)?\s*(v?\d[\w.+-]*)/g)];
      if (
        comparators
          .map((m) => m[0])
          .join('')
          .replace(/[\s,]/g, '') !== clause.replace(/[\s,]/g, '')
      ) {
        return null;
      }
      for (const [, operator = '=', version] of comparators) {
        if (operator.startsWith('>')) {
          interval.lower = version!;
          interval.lowerInclusive = operator === '>=';
        } else if (operator.startsWith('<')) {
          interval.upper = version!;
          interval.upperInclusive = operator === '<=';
          interval.fixed = operator === '<';
        } else {
          interval.lower = interval.upper = version!;
          interval.lowerInclusive = interval.upperInclusive = true;
        }
      }
    }
    intervals.push(interval);
  }
  if (fixedVersion && !intervals.some((i) => i.fixed && i.upper === fixedVersion)) {
    // The fix is known separately from an inclusive upper bound. Model it as
    // an empty interval so that it is offered without marking anything affected.
    intervals.push({
      lower: fixedVersion,
      lowerInclusive: false,
      upper: fixedVersion,
      upperInclusive: false,
      fixed: true,
    });
  }
  return intervals;
}

/** NuGet's `(, 2.0.0)` notation. */
export function parseNuGetRange(text: string): AffectedInterval[] | null {
  return (
    parseIntervals(text)?.map((i) => ({ ...i, fixed: i.upper !== null && !i.upperInclusive })) ??
    null
  );
}
