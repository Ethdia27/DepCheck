import {
  getEcosystem,
  isCompatibleUpgrade,
  mapConcurrent,
  maxVersion,
  type PackageVersionRef,
  packageKey,
  severityRank,
  type Vulnerability,
  versionKey,
} from '@depcheck/core';
import { ChainPlanner, type UpgradeChain } from './chain.js';
import type { AnalysisInput, RequirementLookup } from './input.js';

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

export interface CandidateAdvisories {
  vulnerabilities: readonly Vulnerability[];
  checked: ReadonlySet<string>;
}

/** Picks the smallest step that removes the most risk. */
export function chooseTargets(
  input: AnalysisInput,
  advisories: CandidateAdvisories,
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

/** Runs versions that are not installed through the advisory sources. */
export type AdvisoryCheck = (refs: PackageVersionRef[]) => Promise<CandidateAdvisories>;

export interface UpgradeAdvice {
  targets: UpgradeTarget[];
  /** How to get to each target, by dependency key. */
  chains: Map<string, UpgradeChain>;
}

/**
 * Decides on versions and routes. A direct dependency gets a single target:
 * nested packages may need a newer release of it than its own advisories do,
 * and nested packages in turn go along with a move that is needed anyway.
 */
export async function planUpgrades(
  input: AnalysisInput,
  check: AdvisoryCheck,
  lookup: RequirementLookup,
): Promise<UpgradeAdvice> {
  const advisories = await check(upgradeCandidates(input));
  const planner = new ChainPlanner(input, lookup);
  const targets = new Map(chooseTargets(input, advisories).map((t) => [t.dependency, t]));
  const chains = new Map<string, UpgradeChain>();
  const plan = (wanted: UpgradeTarget[]) =>
    mapConcurrent(wanted, 8, async (t) => {
      const ownOnly = t.reason === 'outdated';
      chains.set(t.dependency, await planner.plan(t.dependency, t.to, { ownOnly }));
    });
  await plan([...targets.values()]);

  const byKey = new Map(input.dependencies.map((d) => [d.key, d]));
  const known = byDependency(advisories.vulnerabilities);
  const security = [...targets.values()].filter((t) => t.reason === 'security');
  const needed = new Map<string, Set<string>>();
  for (const { dependency } of security) {
    for (const step of chains.get(dependency)!.steps) {
      if (!step.direct || step.dependency === dependency) continue;
      needed.set(step.dependency, (needed.get(step.dependency) ?? new Set()).add(step.to));
    }
  }
  for (const [key, versions] of needed) {
    const target = targets.get(key);
    const d = byKey.get(key)!;
    if (!target) continue;
    const { versioning } = getEcosystem(d.ecosystem);
    const compatible = [...versions].filter((v) => isCompatibleUpgrade(versioning, d.version, v));
    const to = maxVersion(versioning, compatible.length > 0 ? compatible : versions)!;
    if (versioning.compare(to, target.to) <= 0) continue;
    const candidate = versionKey({ ...d, version: to });
    const remaining = known.get(candidate) ?? [];
    if (burden(remaining) > burden(target.remaining)) continue;
    targets.set(key, { ...target, to, remaining, verified: advisories.checked.has(candidate) });
  }
  for (const t of targets.values()) {
    if (t.reason === 'security' || needed.has(t.dependency)) planner.prefer(t.dependency, t.to);
  }
  await plan([...targets.values()]);

  // Routes can end at a newer version than planned, which needs its own check.
  const moved = [...targets.values()].flatMap((target) => {
    const to = chains.get(target.dependency)!.steps.at(-1)!.to;
    return to === target.to
      ? []
      : [{ target, ref: { ...byKey.get(target.dependency)!, version: to } }];
  });
  if (moved.length > 0) {
    const again = await check(
      moved.map(({ ref: { ecosystem, name, version } }) => ({ ecosystem, name, version })),
    );
    const found = byDependency(again.vulnerabilities);
    for (const { target, ref } of moved) {
      const remaining = found.get(versionKey(ref)) ?? [];
      const left = new Set(remaining.map((v) => v.id));
      targets.set(target.dependency, {
        ...target,
        to: ref.version,
        remaining,
        fixes: target.fixes.filter((v) => !left.has(v.id)),
        verified: again.checked.has(versionKey(ref)),
      });
    }
  }
  return { targets: [...targets.values()], chains };
}
