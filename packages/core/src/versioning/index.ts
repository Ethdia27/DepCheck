import type { VersionChange, VersionScheme } from './types.js';

export { inInterval, type Interval, parseIntervals } from './interval.js';
export { mavenScheme } from './maven.js';
export { nugetScheme } from './nuget.js';
export { pep440Scheme } from './pep440.js';
export { cargoScheme, npmScheme } from './semver.js';
export type { VersionChange, VersionScheme } from './types.js';

export function maxVersion(scheme: VersionScheme, versions: Iterable<string>): string | null {
  let best: string | null = null;
  for (const v of versions) if (best === null || scheme.compare(v, best) > 0) best = v;
  return best;
}

export function maxSatisfying(
  scheme: VersionScheme,
  versions: Iterable<string>,
  range: string,
): string | null {
  let stable: string | null = null;
  let any: string | null = null;
  for (const v of versions) {
    if (!scheme.satisfies(v, range)) continue;
    if (any === null || scheme.compare(v, any) > 0) any = v;
    if (!scheme.isPrerelease(v) && (stable === null || scheme.compare(v, stable) > 0)) stable = v;
  }
  return stable ?? any;
}

/** Classifies the step from one version to another by its first differing segment. */
export function versionChange(scheme: VersionScheme, from: string, to: string): VersionChange {
  if (scheme.compare(from, to) === 0) return 'none';
  const a = scheme.release(from);
  const b = scheme.release(to);
  if (!a || !b) return 'major';
  const length = Math.max(a.length, b.length);
  for (let i = 0; i < length; i++) {
    if ((a[i] ?? 0) !== (b[i] ?? 0)) return i === 0 ? 'major' : i === 1 ? 'minor' : 'patch';
  }
  return 'prerelease';
}

/**
 * Whether an upgrade stays on a line that the ecosystem's conventions treat as
 * compatible: same major, or same minor while the major is still zero. This is
 * a convention and not a guarantee.
 */
export function isCompatibleUpgrade(scheme: VersionScheme, from: string, to: string): boolean {
  const a = scheme.release(from);
  const b = scheme.release(to);
  if (!a || !b || scheme.compare(to, from) < 0) return false;
  if (a[0] !== b[0]) return false;
  return a[0] !== 0 || (a[1] ?? 0) === (b[1] ?? 0);
}
