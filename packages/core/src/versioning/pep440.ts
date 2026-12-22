import * as pep440 from '@renovatebot/pep440';
import { totalCompare, type VersionScheme } from './types.js';

const isValid = (v: string): boolean => pep440.valid(v) !== null;

/** Expands Poetry's `^` and `~` operators, which PEP 440 does not define. */
function expandPoetryOperator(clause: string): string {
  const match = /^(\^|~)(?!=)\s*v?(\d+(?:\.\d+)*)(.*)$/.exec(clause);
  if (!match) return clause;
  const [, operator, digits, suffix] = match;
  const parts = digits!.split('.').map(Number);
  let bump: number;
  if (operator === '^') {
    const firstNonZero = parts.findIndex((n) => n !== 0);
    bump = firstNonZero === -1 ? parts.length - 1 : firstNonZero;
  } else {
    bump = parts.length > 1 ? 1 : 0;
  }
  const upper = parts.slice(0, bump + 1);
  upper[bump] = upper[bump]! + 1;
  return `>=${digits}${suffix},<${upper.join('.')}`;
}

/** Normalises to a disjunction of PEP 440 specifier sets. */
function toSpecifiers(range: string): string[] {
  return range.split('||').map((alternative) =>
    alternative
      .split(',')
      .map((c) => c.trim())
      .filter((c) => c !== '' && c !== '*')
      .map((c) => expandPoetryOperator(/^v?\d/.test(c) ? `==${c}` : c))
      .join(','),
  );
}

export const pep440Scheme: VersionScheme = {
  id: 'pep440',
  isValid,
  compare: totalCompare(isValid, (a, b) => pep440.compare(a, b)),
  isPrerelease: (v) => {
    const parsed = pep440.parse(v);
    return parsed !== null && (parsed.is_prerelease || parsed.is_devrelease);
  },
  isValidRange: (r) => toSpecifiers(r).every((s) => s === '' || pep440.validRange(s)),
  satisfies: (v, r) => {
    if (!isValid(v)) return false;
    return toSpecifiers(r).some((s) => {
      if (s === '') return true;
      return pep440.validRange(s) && pep440.satisfies(v, s, { prereleases: true });
    });
  },
  release: (v) => pep440.parse(v)?.release ?? null,
  preferredVersion: () => null,
};
