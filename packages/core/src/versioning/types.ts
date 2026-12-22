export type VersionChange = 'none' | 'prerelease' | 'patch' | 'minor' | 'major';

/**
 * Version semantics of one ecosystem. Implementations must be total: invalid
 * versions never throw, they sort below every valid version.
 */
export interface VersionScheme {
  readonly id: string;
  isValid(version: string): boolean;
  compare(a: string, b: string): number;
  isPrerelease(version: string): boolean;
  isValidRange(range: string): boolean;
  satisfies(version: string, range: string): boolean;
  /** Numeric release segments, e.g. `1.2.3-rc.1` → `[1, 2, 3]`. */
  release(version: string): number[] | null;
  /**
   * The version a bare requirement prefers, for ecosystems where a plain
   * version is a preference and not a constraint (Maven, NuGet).
   */
  preferredVersion(range: string): string | null;
}

/** Wraps a comparator so that invalid versions sort first, deterministically. */
export function totalCompare(
  isValid: (v: string) => boolean,
  compare: (a: string, b: string) => number,
): (a: string, b: string) => number {
  return (a, b) => {
    const validA = isValid(a);
    const validB = isValid(b);
    if (validA && validB) return Math.sign(compare(a, b));
    if (validA !== validB) return validA ? 1 : -1;
    return a === b ? 0 : a < b ? -1 : 1;
  };
}
