import { inInterval, parseIntervals } from './interval.js';
import { totalCompare, type VersionScheme } from './types.js';

interface NuGetVersion {
  release: [number, number, number, number];
  prerelease: string[];
}

const VERSION =
  /^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9a-z-]+(?:\.[0-9a-z-]+)*))?(?:\+[0-9a-z-.]+)?$/i;

function parse(version: string): NuGetVersion | null {
  const m = VERSION.exec(version.trim());
  if (!m) return null;
  return {
    release: [Number(m[1]), Number(m[2] ?? 0), Number(m[3] ?? 0), Number(m[4] ?? 0)],
    prerelease: m[5] ? m[5].toLowerCase().split('.') : [],
  };
}

function compareParsed(a: NuGetVersion, b: NuGetVersion): number {
  for (let i = 0; i < 4; i++) {
    const d = a.release[i]! - b.release[i]!;
    if (d !== 0) return d;
  }
  if (a.prerelease.length === 0 || b.prerelease.length === 0) {
    return b.prerelease.length - a.prerelease.length;
  }
  for (let i = 0; i < Math.max(a.prerelease.length, b.prerelease.length); i++) {
    const x = a.prerelease[i];
    const y = b.prerelease[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    if (x === y) continue;
    const nx = /^\d+$/.test(x);
    const ny = /^\d+$/.test(y);
    if (nx && ny) return Number(x) - Number(y);
    if (nx !== ny) return nx ? -1 : 1;
    return x < y ? -1 : 1;
  }
  return 0;
}

const isValid = (v: string): boolean => parse(v) !== null;
const compare = totalCompare(isValid, (a, b) => compareParsed(parse(a)!, parse(b)!));

/** `1.*` → `[1.0, 2.0)`; `*` → any. Returns null when not a floating range. */
function floatingBounds(range: string): { lower: string; upper: string | null } | null {
  const m = /^(\d+(?:\.\d+){0,2}\.)?\*(?:-\*)?$/.exec(range);
  if (!m) return null;
  if (!m[1]) return { lower: '0.0.0', upper: null };
  const parts = m[1].slice(0, -1).split('.').map(Number);
  const upper = [...parts];
  upper[upper.length - 1]! += 1;
  return { lower: parts.join('.'), upper: `${upper.join('.')}-0` };
}

export const nugetScheme: VersionScheme = {
  id: 'nuget',
  isValid,
  compare,
  isPrerelease: (v) => (parse(v)?.prerelease.length ?? 0) > 0,
  isValidRange: (range) => {
    const r = range.trim();
    if (r === '' || isValid(r) || floatingBounds(r)) return true;
    const intervals = parseIntervals(r);
    return (
      intervals !== null &&
      intervals.length === 1 &&
      [intervals[0]!.lower, intervals[0]!.upper].every((b) => b === null || isValid(b))
    );
  },
  satisfies: (v, range) => {
    const r = range.trim();
    if (!isValid(v)) return false;
    if (r === '') return true;
    if (isValid(r)) return compare(v, r) >= 0;
    const floating = floatingBounds(r);
    if (floating) {
      return (
        compare(v, floating.lower) >= 0 &&
        (floating.upper === null || compare(v, floating.upper) < 0)
      );
    }
    const intervals = parseIntervals(r);
    return intervals?.length === 1 && inInterval(v, intervals[0]!, compare);
  },
  release: (v) => {
    const p = parse(v);
    if (!p) return null;
    return p.release[3] === 0 ? p.release.slice(0, 3) : [...p.release];
  },
  preferredVersion: (r) => (isValid(r.trim()) ? r.trim() : null),
};
