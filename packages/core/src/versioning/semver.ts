import semver from 'semver';
import { totalCompare, type VersionScheme } from './types.js';

const LOOSE = { loose: true } as const;
const isValid = (v: string): boolean => semver.valid(v, LOOSE) !== null;

function release(version: string): number[] | null {
  const parsed = semver.parse(version, LOOSE);
  return parsed ? [parsed.major, parsed.minor, parsed.patch] : null;
}

const base = {
  isValid,
  compare: totalCompare(isValid, (a, b) => semver.compare(a, b, LOOSE)),
  isPrerelease: (v: string) => (semver.prerelease(v, LOOSE)?.length ?? 0) > 0,
  release,
  preferredVersion: () => null,
};

export const npmScheme: VersionScheme = {
  id: 'npm',
  ...base,
  isValidRange: (r) => semver.validRange(r, LOOSE) !== null,
  satisfies: (v, r) => semver.satisfies(v, r, LOOSE),
};

/** Cargo requirements are comma separated and default to caret. */
export function cargoRangeToSemver(range: string): string | null {
  const parts = range
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length === 0) return '*';
  const converted = parts.map((p) => (/^\d/.test(p) && !p.includes('*') ? `^${p}` : p));
  return semver.validRange(converted.join(' '), LOOSE);
}

export const cargoScheme: VersionScheme = {
  id: 'cargo',
  ...base,
  isValidRange: (r) => cargoRangeToSemver(r) !== null,
  satisfies: (v, r) => {
    const converted = cargoRangeToSemver(r);
    return converted !== null && semver.satisfies(v, converted, LOOSE);
  },
};
