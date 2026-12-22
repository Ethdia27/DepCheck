import {
  type DependencyReport,
  daysBetween,
  derivedProvenance,
  type Evidence,
  type Finding,
  findVersion,
  formatAge,
  getEcosystem,
  isCompatibleUpgrade,
  maxVersion,
  packageKey,
  projectId,
  type Recommendation,
  severityRank,
  type Vulnerability,
} from '@depcheck/core';
import { requirementAllows } from '@depcheck/graph';
import { findAlternatives, successorFromMessage } from './alternatives.js';
import type { ChainStep, UpgradeChain } from './chain.js';
import type { AlternativeInfo, AnalysisInput, UnusedPackage } from './input.js';
import { overrideInstructions } from './overrides.js';
import type { UpgradeTarget } from './targets.js';

export interface RecommendationInput extends AnalysisInput {
  targets: readonly UpgradeTarget[];
  /** By dependency key. */
  chains: ReadonlyMap<string, UpgradeChain>;
  unused: readonly UnusedPackage[];
  /** By `packageKey`; collected for the names from `alternativeNames`. */
  alternatives?: ReadonlyMap<string, AlternativeInfo>;
  /** Package manager by dependency key. */
  packageManagers: ReadonlyMap<string, string>;
}

type Priority = Recommendation['priority'];
type Breaking = Recommendation['breaking'];
type Draft = Omit<
  Recommendation,
  'id' | 'requiresApproval' | 'alternatives' | 'steps' | 'evidence'
> &
  Partial<Pick<Recommendation, 'alternatives' | 'steps'>> & {
    evidence: [Evidence, ...Evidence[]];
    subject?: string;
  };

const PRIORITIES: Priority[] = ['urgent', 'high', 'medium', 'low'];
/** Ecosystems whose version numbers promise compatibility by convention. */
const SEMVER = new Set(['npm', 'cargo', 'nuget']);

function breakingRisk(ecosystem: string, from: string, to: string): Breaking {
  const { versioning } = getEcosystem(ecosystem);
  if (!isCompatibleUpgrade(versioning, from, to)) return 'likely';
  return SEMVER.has(ecosystem) ? 'unlikely' : 'possible';
}
const BREAKING_ORDER: Breaking[] = ['unlikely', 'unknown', 'possible', 'likely'];
const worst = (values: Breaking[]): Breaking =>
  values.reduce<Breaking>(
    (a, b) => (BREAKING_ORDER.indexOf(b) > BREAKING_ORDER.indexOf(a) ? b : a),
    'unlikely',
  );

function securityPriority(vulnerabilities: readonly Vulnerability[], devOnly: boolean): Priority {
  const top = Math.max(...vulnerabilities.map((v) => severityRank(v.severity)));
  const index = Math.min(3, Math.max(0, 5 - top) + (devOnly ? 1 : 0));
  return PRIORITIES[index]!;
}

const plural = (n: number, one: string): string =>
  `${n} ${n === 1 ? one : `${one.replace(/y$/, 'ie')}s`}`;
const list = (items: string[], max = 5): string =>
  items.length <= max
    ? items.join(', ')
    : `${items.slice(0, max).join(', ')} and ${items.length - max} more`;

/** Replacement candidates whose existence and health are worth looking up. */
export function alternativeNames(input: AnalysisInput): { ecosystem: string; name: string }[] {
  const names = new Map<string, { ecosystem: string; name: string }>();
  for (const { dependency } of replaceable(input)) {
    for (const { name } of suggestions(input, dependency).packages) {
      const ref = { ecosystem: dependency.ecosystem, name };
      names.set(packageKey(ref), ref);
    }
  }
  return [...names.values()];
}

/** Dependencies that a source states to be deprecated or unmaintained. */
function replaceable(input: AnalysisInput) {
  const reasons = Map.groupBy(
    input.findings.filter(
      (f) =>
        f.basis === 'verified' &&
        (f.type === 'unmaintained' ||
          // A single deprecated version is solved by upgrading.
          (f.type === 'deprecated' && f.severity !== 'low')),
    ),
    (f) => f.dependency,
  );
  return input.dependencies
    .filter((d) => d.direct && reasons.has(d.key))
    .map((dependency) => ({ dependency, findings: reasons.get(dependency.key)! }));
}

function suggestions(input: AnalysisInput, d: DependencyReport) {
  const known = d.ecosystem === 'npm' ? findAlternatives(d.name) : null;
  const message = input.profiles.get(packageKey(d))?.deprecated?.value;
  const successor = message ? successorFromMessage(message) : null;
  const packages = (known?.alternatives ?? []).flatMap((a) =>
    a.name ? [{ name: a.name, note: a.note, ...(a.url ? { url: a.url } : {}) }] : [],
  );
  if (successor && successor !== d.name && !packages.some((p) => p.name === successor)) {
    packages.unshift({ name: successor, note: 'Named in the deprecation notice' });
  }
  const native = (known?.alternatives ?? []).filter((a) => a.name === null);
  return { packages: packages.slice(0, 4), native, fromMaintainers: successor !== null };
}

/** Builds advice from a finished analysis. Nothing here changes a project. */
export function recommend(input: RecommendationInput): Recommendation[] {
  const byKey = new Map(input.dependencies.map((d) => [d.key, d]));
  const derived = derivedProvenance(input.now.toISOString());
  const results: Recommendation[] = [];
  const covered = new Set<string>();
  const add = ({ subject, ...draft }: Draft) => {
    results.push({
      id: ['rec', draft.type, draft.dependency, subject].filter(Boolean).join('|'),
      alternatives: [],
      steps: [],
      ...draft,
      requiresApproval: true,
    });
  };

  // Malware: get rid of it before anything else.
  for (const [key, group] of Map.groupBy(
    input.vulnerabilities.filter((v) => v.malicious),
    (v) => v.dependency,
  )) {
    const d = byKey.get(key);
    if (!d) continue;
    covered.add(key);
    add({
      type: 'remove',
      priority: 'urgent',
      dependency: key,
      title: `Remove ${d.name}@${d.version}, which is reported as malicious`,
      rationale:
        'An advisory database lists this version as malware. Removing the package does not undo what it may have done: treat machines that installed it as compromised and rotate credentials they could reach.',
      steps: d.direct
        ? [`Remove ${d.name} from the project`, 'Delete installed copies and reinstall']
        : [`Find a release of ${byKey.get(d.path[1] ?? '')?.name ?? 'the parent'} without it`],
      breaking: 'unknown',
      resolves: group.map((v) => `malicious|${key}|${v.id}`),
      confidence: 'high',
      evidence: group.map((v) => ({
        statement: `${v.id}: ${v.summary}`,
        value: v.id,
        ...(v.sources[0] ? { provenance: v.sources[0] } : {}),
      })) as [Evidence, ...Evidence[]],
    });
  }

  // One upgrade of a direct dependency often repairs several nested packages.
  const nested = new Map<string, UpgradeTarget[]>();
  const own = new Map<string, UpgradeTarget>();
  for (const target of input.targets) {
    if (covered.has(target.dependency)) continue;
    const chain = input.chains.get(target.dependency);
    if (chain?.kind !== 'chain') own.set(target.dependency, target);
    // Routine updates are only worth a line when they are easy to act on.
    else if (target.reason === 'security') {
      const moves = directMoves(chain)
        .map((s) => `${s.dependency}>${s.to}`)
        .sort()
        .join('|');
      nested.set(moves, [...(nested.get(moves) ?? []), target]);
    }
  }
  for (const group of nested.values()) {
    const moves = directMoves(input.chains.get(group[0]!.dependency)!);
    const parent = moves.length === 1 ? own.get(moves[0]!.dependency) : undefined;
    if (parent && (parent.reason === 'outdated' || moves[0]!.to === parent.to)) {
      own.delete(parent.dependency);
    }
    if (parent?.reason === 'security' && moves[0]!.to === parent.to) {
      add(describeUpgrade(input, byKey, parent, group));
    } else addParentUpgrade(input, byKey, moves, group, add);
  }
  for (const target of own.values()) {
    const blocked = input.chains.get(target.dependency)?.kind === 'blocked';
    if (target.reason === 'security' || !blocked) add(describeUpgrade(input, byKey, target));
  }

  for (const { dependency: d, findings } of replaceable(input)) {
    addReplacement(input, d, findings, add);
    covered.add(d.key);
  }

  // Unused packages.
  for (const u of input.unused) {
    const project = projectId(u.directory);
    const edge = input.graph.has(project)
      ? input.graph.dependenciesOf(project).find((e) => byKey.get(e.to)?.name === u.name)
      : undefined;
    const d = edge && byKey.get(edge.to);
    if (!d || covered.has(d.key)) continue;
    covered.add(d.key);
    const exclusive = exclusiveDependencies(input, d.key);
    add({
      type: 'remove',
      subject: u.directory || '.',
      priority: 'low',
      dependency: d.key,
      title: `Check whether ${d.name} is still needed`,
      rationale: `Its name does not appear in any source or configuration file${u.directory ? ` of ${u.directory}` : ''}. It could still be loaded indirectly, so confirm before removing it.${exclusive > 0 ? ` Removing it would also drop ${plural(exclusive, 'transitive package')}.` : ''}`,
      steps: [`Remove ${d.name} and run the test suite`],
      breaking: 'possible',
      resolves: [],
      confidence: 'medium',
      evidence: [
        {
          statement: `No mention in ${plural(u.filesSearched, 'file')}`,
          value: u.filesSearched,
          provenance: derived,
        },
      ],
    });
  }

  // Packages the platform has caught up with.
  for (const d of input.dependencies) {
    if (!d.direct || d.devOnly || d.ecosystem !== 'npm' || covered.has(d.key)) continue;
    const known = findAlternatives(d.name);
    const builtIn = known?.alternatives.filter((a) => a.name === null) ?? [];
    if (!known || builtIn.length === 0) continue;
    add({
      type: 'remove',
      subject: 'built-in',
      priority: 'low',
      dependency: d.key,
      title: `${d.name} can be replaced with ${known.kind === 'simple' ? 'a few lines of code' : 'built-in features'}`,
      rationale: 'Fewer dependencies mean fewer packages to track, audit and update.',
      steps: builtIn.map((a) => a.note),
      breaking: 'possible',
      resolves: [],
      confidence: 'medium',
      evidence: builtIn.map((a) => ({
        statement: a.note,
        provenance: { ...derived, source: 'module-replacements', ...(a.url ? { url: a.url } : {}) },
      })) as [Evidence, ...Evidence[]],
    });
  }

  addDeduplications(input, add);
  const isMalware = (r: Recommendation) => r.type === 'remove' && r.priority === 'urgent';
  return results.sort(
    (a, b) =>
      Number(isMalware(b)) - Number(isMalware(a)) ||
      PRIORITIES.indexOf(a.priority) - PRIORITIES.indexOf(b.priority) ||
      b.resolves.length - a.resolves.length ||
      (a.id < b.id ? -1 : 1),
  );
}

/** Direct children that nothing else needs. */
function exclusiveDependencies(input: AnalysisInput, key: string): number {
  return input.graph
    .dependenciesOf(key)
    .filter((e) => input.graph.dependentsOf(e.to).every((p) => p.from === key)).length;
}

const directMoves = (chain: UpgradeChain): ChainStep[] => {
  const direct = chain.steps.filter((s) => s.direct);
  return direct.length > 0 ? direct : chain.steps.slice(0, 1);
};

/** Advisories that the suggested versions do not get rid of. */
function leftover(targets: UpgradeTarget[]): string {
  const affected = targets.filter((t) => t.remaining.length > 0);
  if (affected.length === 0) return '';
  const items = affected.map(
    (t) => `${list(t.remaining.map((v) => v.id))} in ${nameOf(t.dependency)} ${t.to}`,
  );
  return ` This does not resolve everything: ${items.join('; ')} would remain.`;
}

const nameOf = (key: string): string => key.slice(key.indexOf(':') + 1, key.lastIndexOf('@'));

/** Why a target is worth moving to, stated as evidence. */
function targetEvidence(input: RecommendationInput, target: UpgradeTarget): Evidence[] {
  const name = nameOf(target.dependency);
  return [
    ...target.fixes.map((v) => ({
      statement: `${v.id} (${v.severity}) is fixed in ${name} ${v.recommendedVersion ?? target.to}`,
      value: v.recommendedVersion,
      ...(v.sources[0] ? { provenance: v.sources[0] } : {}),
    })),
    {
      statement: target.verified
        ? target.remaining.length === 0
          ? `No advisory applies to ${name} ${target.to}`
          : `${plural(target.remaining.length, 'advisory')} still apply to ${name} ${target.to}: ${list(target.remaining.map((v) => v.id))}`
        : `${name} ${target.to} could not be checked for advisories`,
      provenance: derivedProvenance(input.now.toISOString()),
    },
  ];
}

/** Findings that disappear once the target version is installed. */
function resolvedFindings(input: RecommendationInput, target: UpgradeTarget): string[] {
  const latest = input.dependencies.find((d) => d.key === target.dependency)?.latest;
  return input.findings
    .filter(
      (f) =>
        f.dependency === target.dependency &&
        ((f.type === 'vulnerability' && target.fixes.some((v) => v.id === f.subject)) ||
          (f.type === 'outdated' && target.to === latest) ||
          f.type === 'yanked' ||
          (f.type === 'deprecated' && f.severity === 'low')),
    )
    .map((f) => f.id);
}

function addParentUpgrade(
  input: RecommendationInput,
  byKey: Map<string, DependencyReport>,
  moves: ChainStep[],
  group: UpgradeTarget[],
  add: (draft: Draft) => void,
): void {
  const first = byKey.get(moves[0]!.dependency)!;
  const names = group.map((t) => byKey.get(t.dependency)!.name);
  const devOnly = group.every((t) => byKey.get(t.dependency)!.devOnly);
  const chains = group.map((t) => input.chains.get(t.dependency)!);
  add({
    type: 'parent-upgrade',
    subject: moves.map((s) => s.to).join(','),
    priority: securityPriority(
      group.flatMap((t) => t.fixes),
      devOnly,
    ),
    dependency: first.key,
    from: first.version,
    to: moves[0]!.to,
    title: `Upgrade ${list(
      moves.map((s) => `${s.name} to ${s.to}`),
      3,
    )} to fix ${list(names, 3)}`,
    rationale: `Fixes ${list(group.flatMap((t) => t.fixes.map((v) => v.id)))}. The installed releases hold ${list(names, 3)} back; these accept the fixed versions.${leftover(group)}`,
    steps: mergeSteps(chains),
    breaking: worst(moves.map((s) => breakingRisk(first.ecosystem, s.from, s.to))),
    resolves: group.flatMap((t) => resolvedFindings(input, t)),
    confidence:
      group.every((t) => t.verified) && chains.every((c) => !c.uncertain) ? 'high' : 'medium',
    evidence: group.flatMap((t) => targetEvidence(input, t)) as [Evidence, ...Evidence[]],
  });
}

function mergeSteps(chains: UpgradeChain[]): string[] {
  const steps = chains.flatMap((c) => c.steps);
  return [
    ...new Set([
      ...steps.filter((s) => s.direct).map(describeStep),
      ...steps.filter((s) => !s.direct).map(describeStep),
    ]),
  ];
}

function describeUpgrade(
  input: RecommendationInput,
  byKey: Map<string, DependencyReport>,
  target: UpgradeTarget,
  /** Nested packages that the same step repairs. */
  nested: UpgradeTarget[] = [],
): Draft {
  const d = byKey.get(target.dependency)!;
  const chain = input.chains.get(d.key);
  const fixes = [target, ...nested].flatMap((t) => t.fixes);
  const security = fixes.length > 0;

  const { to } = target;
  const manager = input.packageManagers.get(d.key) ?? d.ecosystem;
  const label = `${d.name} ${d.version} → ${to}`;
  const profile = input.profiles.get(packageKey(d));
  const published = findVersion(profile, to)?.publishedAt;

  const evidence = [target, ...nested].flatMap((t) => targetEvidence(input, t));
  if (published && profile?.versions) {
    evidence.push({
      statement: `${d.name} ${to} was published ${formatAge(Math.max(0, daysBetween(published, input.now)))} ago`,
      value: published,
      provenance: profile.versions.provenance,
    });
  }
  const nestedNames = nested.map((t) => byKey.get(t.dependency)!.name);
  const why = security
    ? `Fixes ${list(fixes.map((v) => v.id))}.${
        nested.length > 0
          ? ` This includes advisories in ${list(nestedNames)}, which ${d.name} brings in.`
          : ''
      }${leftover([target, ...nested])}`
    : `${to} is the newest ${to === d.latest ? 'release' : 'release on the current compatibility line'}.`;
  const base = {
    dependency: d.key,
    from: d.version,
    to,
    priority: security
      ? securityPriority(
          fixes,
          [target, ...nested].every((t) => byKey.get(t.dependency)!.devOnly),
        )
      : ('low' as const),
    resolves: [target, ...nested].flatMap((t) => resolvedFindings(input, t)),
    evidence: evidence as [Evidence, ...Evidence[]],
    confidence: (chain && !chain.uncertain && [target, ...nested].every((t) => t.verified)
      ? 'high'
      : 'medium') as Recommendation['confidence'],
  };
  const own = breakingRisk(d.ecosystem, d.version, to);
  const follow = mergeSteps(nested.map((t) => input.chains.get(t.dependency)!)).filter((s) =>
    s.startsWith('Then'),
  );

  switch (chain?.kind) {
    case 'refresh':
      return {
        ...base,
        type: 'refresh-lockfile',
        title: `Update ${label} in the lockfile`,
        rationale: `${why} Every requirement in the tree already allows this version.`,
        steps: [`Refresh ${d.name} to ${to} or newer`, ...follow],
        breaking: own,
      };
    case 'blocked': {
      const parent = byKey.get(chain.blockedBy!.dependency);
      const held = `${parent?.name}@${parent?.version} requires ${d.name} ${chain.blockedBy!.range}, and no newer release of it was found that accepts ${to}.`;
      const instructions = overrideInstructions(manager, d.name, to);
      return {
        ...base,
        type: 'override',
        title: instructions
          ? `Override ${d.name} to ${to}`
          : `${d.name} ${to} is blocked by ${parent?.name}`,
        rationale: `${why} ${held} ${
          instructions
            ? 'Forcing the version puts it outside the range the parent was tested with, so run your tests.'
            : `${manager} cannot override this requirement. Ask ${parent?.name} for an update, or replace it.`
        }`,
        steps: [instructions ?? `Follow up with the maintainers of ${parent?.name}`],
        breaking: own === 'unlikely' ? 'possible' : own,
        confidence: 'medium',
      };
    }
    default:
      return {
        ...base,
        type: 'upgrade',
        title: `Upgrade ${label}`,
        rationale: why,
        steps: [`Change the requirement for ${d.name} to ${to}`, ...follow],
        breaking: own,
      };
  }
}

const describeStep = (s: ChainStep): string =>
  `${s.direct ? 'Upgrade' : 'Then refresh'} ${s.name} ${s.from} → ${s.to}`;

function addReplacement(
  input: RecommendationInput,
  d: DependencyReport,
  findings: Finding[],
  add: (draft: Draft) => void,
): void {
  const { packages, native, fromMaintainers } = suggestions(input, d);
  const alternatives = packages.flatMap((p) => {
    const info = input.alternatives?.get(packageKey({ ecosystem: d.ecosystem, name: p.name }));
    if (info && !info.exists) return [];
    const score = info?.health?.overall;
    return [
      {
        ...p,
        note:
          score == null
            ? p.note
            : `${p.note}; health ${score}${d.health.overall === null ? '' : ` compared with ${d.health.overall}`}`,
      },
    ];
  });
  const evidence = findings.flatMap((f) =>
    f.evidence.length > 0 ? f.evidence : [{ statement: f.title }],
  );
  add({
    type: 'replace',
    priority: d.devOnly ? 'low' : 'medium',
    dependency: d.key,
    title:
      alternatives.length > 0
        ? `Replace ${d.name} with ${list(
            alternatives.map((a) => a.name),
            3,
          ).replace(/, ([^,]*)$/, ' or $1')}`
        : native.length > 0
          ? `Replace ${d.name} with built-in features`
          : `Look for a maintained alternative to ${d.name}`,
    rationale: `${findings.map((f) => `${f.title}.`).join(' ')}${
      alternatives.length + native.length === 0
        ? ' DepCheck knows of no documented replacement.'
        : ''
    }`,
    alternatives,
    steps: native.map((a) => a.note),
    breaking: 'likely',
    resolves: findings.map((f) => f.id),
    confidence: fromMaintainers
      ? 'high'
      : alternatives.length + native.length > 0
        ? 'medium'
        : 'low',
    evidence: evidence as [Evidence, ...Evidence[]],
  });
}

/** Copies that a newer installed version could stand in for. */
function addDeduplications(input: RecommendationInput, add: (draft: Draft) => void): void {
  const groups = Map.groupBy(
    input.dependencies.filter(
      (d) => (d.ecosystem === 'npm' || d.ecosystem === 'cargo') && d.source.type === 'registry',
    ),
    (d) => packageKey(d),
  );
  for (const versions of groups.values()) {
    if (versions.length < 2) continue;
    const { ecosystem } = versions[0]!;
    const { versioning } = getEcosystem(ecosystem);
    const redundant = versions.flatMap((older) => {
      const ranges = input.graph.dependentsOf(older.key).map((e) => e.range);
      const stand = maxVersion(
        versioning,
        versions
          .filter(
            (v) =>
              versioning.compare(v.version, older.version) > 0 &&
              ranges.length > 0 &&
              ranges.every(
                (r) =>
                  r !== undefined &&
                  versioning.isValidRange(r) &&
                  requirementAllows(ecosystem, r, v.version),
              ),
          )
          .map((v) => v.version),
      );
      return stand ? [{ older, stand }] : [];
    });
    if (redundant.length === 0) continue;
    const { older, stand } = redundant[0]!;
    add({
      type: 'deduplicate',
      priority: 'low',
      dependency: older.key,
      from: older.version,
      to: stand,
      title: `Remove ${plural(redundant.length, 'duplicate copy')} of ${older.name}`,
      rationale: `Everything that uses ${list(redundant.map((r) => r.older.version))} also accepts ${stand}, which is installed already.`,
      steps: [`Deduplicate ${older.name} in the lockfile`],
      breaking: 'unlikely',
      resolves: [],
      confidence: 'high',
      evidence: redundant.map((r) => ({
        statement: `${plural(input.graph.dependentsOf(r.older.key).length, 'requirement')} on ${older.name}@${r.older.version} accept ${r.stand}`,
        provenance: derivedProvenance(input.now.toISOString()),
      })) as [Evidence, ...Evidence[]],
    });
  }
}
