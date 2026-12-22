import {
  getEcosystem,
  type PackageVersionRef,
  packageKey,
  severityRank,
  type Vulnerability,
  versionKey,
} from '@depcheck/core';
import type { AnalysisInput } from './input.js';

/** The version a dependency should move to, and what that achieves. */
export interface UpgradeTarget {
  dependency: string;
  to: string;
  reason: 'security' | 'outdated';
  fixes: Vulnerability[];
  /** Advisories that still apply to `to`. */
  remaining: Vulnerability[];
  /** `to` itself was checked against the advisory sources. */
  verified: boolean;
}

/** Versions worth considering for one dependency, in order of preference. */
function candidatesFor(
  input: Pick<AnalysisInput, 'profiles'>,
  dependency: AnalysisInput['dependencies'][number],
  vulnerabilities: readonly Vulnerability[],
): string[] {
  const { versioning } = getEcosystem(dependency.ecosystem);
  const fixes = vulnerabilities.flatMap((v) => v.recommendedVersion ?? []);
  if (fixes.length === 0 && (vulnerabilities.length > 0 || !dependency.direct)) return [];
  const newer = (v: string | null): v is string =>
    v !== null && versioning.isValid(v) && versioning.compare(v, dependency.version) > 0;

  const result: string[] = [];
  if (fixes.length > 0) {
    // The smallest version that contains every known fix.
    const floor = fixes.reduce((a, b) => (versioning.compare(a, b) >= 0 ? a : b));
    const published = input.profiles.get(packageKey(dependency))?.versions?.value;
    const usable = published
      ?.filter(
        (v) =>
          !v.yanked &&
          (!versioning.isPrerelease(v.version) || v.version === floor) &&
          versioning.compare(v.version, floor) >= 0,
      )
      .map((v) => v.version)
      .sort(versioning.compare);
    // An advisory can name a fix that was never published or was withdrawn.
    result.push(usable ? (usable[0] ?? '') : floor);
  }
  result.push(dependency.latestCompatible ?? '', dependency.latest ?? '');
  return [...new Set(result)].filter(newer);
}

const byDependency = (vulnerabilities: readonly Vulnerability[]) =>
  Map.groupBy(vulnerabilities, (v) => v.dependency);

/** Every version that must be checked for advisories before it is suggested. */
export function upgradeCandidates(input: AnalysisInput): PackageVersionRef[] {
  const affected = byDependency(input.vulnerabilities);
  const refs = new Map<string, PackageVersionRef>();
  for (const d of input.dependencies) {
    if (d.source.type !== 'registry') continue;
    for (const version of candidatesFor(input, d, affected.get(d.key) ?? [])) {
      const ref = { ecosystem: d.ecosystem, name: d.name, version };
      refs.set(versionKey(ref), ref);
    }
  }
  return [...refs.values()];
}

const burden = (vulnerabilities: readonly Vulnerability[]): number =>
  vulnerabilities.reduce(
    (total, v) => total + (v.malicious ? 10_000 : 10 ** severityRank(v.severity)),
    0,
  );

/** Picks the smallest step that removes the most risk. */
export function chooseTargets(
  input: AnalysisInput,
  advisories: { vulnerabilities: readonly Vulnerability[]; checked: ReadonlySet<string> },
): UpgradeTarget[] {
  const affected = byDependency(input.vulnerabilities);
  const known = byDependency(advisories.vulnerabilities);
  const targets: UpgradeTarget[] = [];
  for (const d of input.dependencies) {
    if (d.source.type !== 'registry') continue;
    const current = affected.get(d.key) ?? [];
    const options = candidatesFor(input, d, current).map((to) => {
      const key = versionKey({ ecosystem: d.ecosystem, name: d.name, version: to });
      return { to, remaining: known.get(key) ?? [], verified: advisories.checked.has(key) };
    });
    // Unverified candidates may hide problems, so a verified one goes first.
    const clean =
      options.find((o) => o.verified && o.remaining.length === 0) ??
      options.find((o) => o.remaining.length === 0) ??
      options.toSorted((a, b) => burden(a.remaining) - burden(b.remaining))[0];
    if (!clean) continue;
    // Never trade a clean version for one with advisories.
    if (clean.remaining.length > 0 && burden(clean.remaining) >= burden(current)) continue;
    const left = new Set(clean.remaining.map((v) => v.id));
    targets.push({
      dependency: d.key,
      ...clean,
      reason: current.length > 0 ? 'security' : 'outdated',
      fixes: current.filter((v) => !left.has(v.id)),
    });
  }
  return targets;
}
