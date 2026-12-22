import {
  assessLicense,
  type DependencyEdge,
  type DependencyReport,
  type Finding,
  getEcosystem,
  type HealthScore,
  isCompatibleUpgrade,
  maxVersion,
  type PackageProfile,
  RecommendationSchema,
  type VersionRequirement,
  type Vulnerability,
  versionChange,
} from '@depcheck/core';
import { DependencyGraph } from '@depcheck/graph';
import {
  type AdvisoryCheck,
  alternativeNames,
  findAlternatives,
  overrideInstructions,
  planUpgrades,
  type RecommendationInput,
  recommend,
  successorFromMessage,
  upgradeCandidates,
} from '@depcheck/recommendations';
import { describe, expect, it } from 'vitest';

const now = new Date('2026-06-01T00:00:00Z');
const provenance = { source: 'test', fetchedAt: now.toISOString(), cached: false };
const health: HealthScore = {
  overall: 50,
  confidence: 1,
  confidenceLevel: 'high',
  categories: [],
  adjustments: [],
};

interface Spec {
  ecosystem?: string;
  /** key → published versions */
  packages: Record<string, string[]>;
  edges: [from: string, to: string, range?: string, scope?: DependencyEdge['scope']][];
  vulnerable?: Record<
    string,
    { fixed: string | null; severity?: Vulnerability['severity']; malicious?: boolean }[]
  >;
  /** `name@version` → requirements */
  requires?: Record<string, Record<string, string>>;
  findings?: Finding[];
  profiles?: Record<string, Partial<PackageProfile>>;
  /** Advisories of candidate versions; `null` means nothing was checked. */
  candidateAdvisories?: Record<string, Vulnerability['severity']> | null;
  extra?: Partial<RecommendationInput>;
}

const vuln = (
  dependency: string,
  i: number,
  v: { fixed: string | null; severity?: Vulnerability['severity']; malicious?: boolean },
): Vulnerability => ({
  id: `GHSA-${dependency.split(':').at(-1)!.split('@')[0]}-${i}`,
  aliases: [],
  summary: 'Bug',
  severity: v.severity ?? 'high',
  cwes: [],
  malicious: v.malicious ?? false,
  dependency,
  affectedRanges: [],
  fixedVersions: v.fixed ? [v.fixed] : [],
  recommendedVersion: v.fixed,
  references: [],
  paths: [],
  sources: [provenance],
});

async function analyse(spec: Spec) {
  const ecosystem = spec.ecosystem ?? 'npm';
  const { versioning } = getEcosystem(ecosystem);
  const key = (id: string) => (id === '.' ? 'project:.' : `${ecosystem}:${id}`);
  const edges = spec.edges.map(([from, to, range, scope]) => ({
    from: key(from),
    to: key(to),
    scope: scope ?? ('production' as const),
    ...(range ? { range } : {}),
  }));
  const nodes = Object.keys(spec.packages).map((id) => {
    const at = id.lastIndexOf('@');
    return { key: key(id), ecosystem, name: id.slice(0, at), version: id.slice(at + 1) };
  });
  const graph = new DependencyGraph({
    importers: [{ id: 'project:.', name: 'app' }],
    dependencies: nodes,
    edges,
  });
  const dependencies = nodes.map((n): DependencyReport => {
    const versions = spec.packages[`${n.name}@${n.version}`]!;
    const latest = maxVersion(versioning, versions);
    return {
      ...n,
      purl: '',
      source: { type: 'registry' },
      direct: graph.depth(n.key) === 1,
      depth: graph.depth(n.key),
      scopes: ['production'],
      devOnly: !graph.isProduction(n.key),
      importers: [],
      path: graph.paths(n.key, 1)[0] ?? [],
      dependencyCount: 0,
      dependentCount: 0,
      latest,
      latestCompatible: maxVersion(
        versioning,
        versions.filter((v) => isCompatibleUpgrade(versioning, n.version, v)),
      ),
      updateType: versionChange(versioning, n.version, latest!),
      publishedAt: null,
      license: assessLicense('MIT'),
      maintainers: [],
      repository: null,
      metrics: [],
      health,
      gaps: [],
    };
  });
  const profiles = new Map(
    nodes.map((n): [string, PackageProfile] => [
      `${ecosystem}:${n.name}`,
      {
        ecosystem,
        name: n.name,
        gaps: [],
        versions: {
          value: spec.packages[`${n.name}@${n.version}`]!.map((version) => ({
            version,
            publishedAt: '2026-05-01T00:00:00Z',
          })),
          provenance,
        },
        ...spec.profiles?.[n.name],
      },
    ]),
  );
  const vulnerabilities = Object.entries(spec.vulnerable ?? {}).flatMap(([id, vs]) =>
    vs.map((v, i) => vuln(key(id), i, v)),
  );
  const findings = [
    ...(spec.findings ?? []),
    ...vulnerabilities.map(
      (v): Finding => ({
        id: `vulnerability|${v.dependency}|${v.id}`,
        type: 'vulnerability',
        basis: 'verified',
        severity: v.severity,
        title: '',
        description: '',
        dependency: v.dependency,
        subject: v.id,
        evidence: [],
      }),
    ),
  ];
  const input = { dependencies, profiles, vulnerabilities, findings, graph, now };
  const candidates = upgradeCandidates(input).map((c) => `${c.name}@${c.version}`);
  const bad = spec.candidateAdvisories;
  const check: AdvisoryCheck = async (refs) => {
    const wanted = new Set(refs.map((c) => `${c.ecosystem}:${c.name}@${c.version}`));
    return {
      checked: bad === null ? new Set() : wanted,
      vulnerabilities: Object.entries(bad ?? {})
        .map(([id, severity], i) => vuln(key(id), 90 + i, { fixed: null, severity }))
        .filter((v) => wanted.has(v.dependency)),
    };
  };
  const advice = await planUpgrades(input, check, async (_e, name, version) => {
    const requires = spec.requires?.[`${name}@${version}`];
    return requires
      ? Object.entries(requires).map(
          ([n, range]): VersionRequirement => ({ name: n, range, scope: 'production' }),
        )
      : null;
  });
  const recommendations = recommend({
    ...input,
    ...advice,
    unused: [],
    packageManagers: new Map(nodes.map((n) => [n.key, ecosystem])),
    ...spec.extra,
  });
  for (const r of recommendations) RecommendationSchema.parse(r);
  return { recommendations, input, candidates };
}

describe('security upgrades', () => {
  it('suggests the smallest version that contains every fix', async () => {
    const {
      recommendations: [r],
    } = await analyse({
      packages: { 'a@1.0.0': ['1.0.0', '1.0.1', '1.1.0', '1.2.0', '2.0.0'] },
      edges: [['.', 'a@1.0.0', '1.0.0']],
      vulnerable: { 'a@1.0.0': [{ fixed: '1.0.1' }, { fixed: '1.1.0', severity: 'critical' }] },
    });
    expect(r).toMatchObject({
      type: 'upgrade',
      from: '1.0.0',
      to: '1.1.0',
      priority: 'urgent',
      breaking: 'unlikely',
      confidence: 'high',
      requiresApproval: true,
    });
    expect(r!.resolves).toHaveLength(2);
    expect(r!.evidence.map((e) => e.statement)).toContain('No advisory applies to a 1.1.0');
  });

  it('skips a fixed version that has problems of its own', async () => {
    const {
      recommendations: [r],
    } = await analyse({
      packages: { 'a@1.0.0': ['1.0.0', '1.0.1', '1.2.0', '2.0.0'] },
      edges: [['.', 'a@1.0.0', '1.0.0']],
      vulnerable: { 'a@1.0.0': [{ fixed: '1.0.1' }] },
      candidateAdvisories: { 'a@1.0.1': 'critical' },
    });
    expect(r!.to).toBe('1.2.0');
  });

  it('says so when no version is clean, and never suggests a worse one', async () => {
    const spec: Spec = {
      packages: { 'a@1.0.0': ['1.0.0', '2.0.0'] },
      edges: [['.', 'a@1.0.0', '^1.0.0']],
      vulnerable: { 'a@1.0.0': [{ fixed: '2.0.0', severity: 'critical' }] },
    };
    const better = await analyse({ ...spec, candidateAdvisories: { 'a@2.0.0': 'low' } });
    expect(better.recommendations[0]).toMatchObject({
      breaking: 'likely',
      rationale: expect.stringContaining('would remain'),
    });
    expect(
      (await analyse({ ...spec, candidateAdvisories: { 'a@2.0.0': 'critical' } })).recommendations,
    ).toEqual([]);
  });

  it('ignores fixes that were never published and lowers confidence for unchecked ones', async () => {
    const {
      recommendations: [r],
    } = await analyse({
      packages: { 'a@1.0.0': ['1.0.0', '1.0.2'] },
      edges: [['.', 'a@1.0.0', '1.0.0']],
      vulnerable: { 'a@1.0.0': [{ fixed: '1.0.1' }] },
      candidateAdvisories: null,
    });
    expect(r).toMatchObject({ to: '1.0.2', confidence: 'medium' });
    expect(r!.evidence.map((e) => e.statement).join()).toMatch(/could not be checked/);
  });

  it('offers nothing when no fix exists', async () => {
    const { recommendations } = await analyse({
      packages: { 'a@1.0.0': ['1.0.0', '1.1.0'] },
      edges: [['.', 'a@1.0.0', '*']],
      vulnerable: { 'a@1.0.0': [{ fixed: null }] },
    });
    expect(recommendations).toEqual([]);
  });
});

describe('nested packages', () => {
  const packages = {
    'p@1.0.0': ['1.0.0', '1.5.0', '2.0.0'],
    'q@1.0.0': ['1.0.0', '1.1.0'],
    'v@1.0.0': ['1.0.0', '1.1.0', '2.0.0'],
  };
  const edges: Spec['edges'] = [
    ['.', 'p@1.0.0', '^1.0.0'],
    ['p@1.0.0', 'q@1.0.0', '1.0.0'],
    ['q@1.0.0', 'v@1.0.0', '~1.0.0'],
  ];

  it('refreshes the lockfile when every range allows the fix', async () => {
    const { recommendations } = await analyse({
      packages,
      edges: [edges[0]!, edges[1]!, ['q@1.0.0', 'v@1.0.0', '^1.0.0']],
      vulnerable: { 'v@1.0.0': [{ fixed: '1.1.0' }] },
    });
    expect(recommendations[0]).toMatchObject({
      type: 'refresh-lockfile',
      to: '1.1.0',
      confidence: 'high',
    });
  });

  it('walks up the tree to the package the project controls', async () => {
    const {
      recommendations: [r],
    } = await analyse({
      packages,
      edges,
      vulnerable: { 'v@1.0.0': [{ fixed: '1.1.0' }] },
      requires: { 'q@1.1.0': { v: '^1.1.0' }, 'p@1.5.0': { q: '^1.1.0' } },
    });
    expect(r).toMatchObject({
      type: 'parent-upgrade',
      title: 'Upgrade p to 1.5.0 to fix v',
      breaking: 'unlikely',
    });
    expect(r!.steps).toEqual([
      'Upgrade p 1.0.0 → 1.5.0',
      'Then refresh q 1.0.0 → 1.1.0',
      'Then refresh v 1.0.0 → 1.1.0',
    ]);
  });

  it('accepts a parent release that dropped the package', async () => {
    const {
      recommendations: [r],
    } = await analyse({
      packages,
      edges,
      vulnerable: { 'v@1.0.0': [{ fixed: '1.1.0' }] },
      requires: { 'q@1.1.0': {}, 'p@1.5.0': { q: '1.0.0' }, 'p@2.0.0': {} },
    });
    expect(r).toMatchObject({ type: 'parent-upgrade', breaking: 'likely' });
  });

  it('gives one answer when a parent has advisories of its own', async () => {
    const { recommendations } = await analyse({
      packages: {
        'p@1.0.0': ['1.0.0', '1.0.1', '1.5.0'],
        'v@1.0.0': ['1.0.0', '1.1.0'],
        'w@1.0.0': ['1.0.0', '1.1.0'],
      },
      edges: [
        ['.', 'p@1.0.0', '1.0.0'],
        ['p@1.0.0', 'v@1.0.0', '1.0.0'],
        ['p@1.0.0', 'w@1.0.0', '1.0.0'],
      ],
      vulnerable: {
        'p@1.0.0': [{ fixed: '1.0.1', severity: 'low' }],
        'v@1.0.0': [{ fixed: '1.1.0' }],
        'w@1.0.0': [{ fixed: '1.1.0' }],
      },
      requires: { 'p@1.5.0': { v: '^1.1.0', w: '^1.1.0' } },
    });
    expect(recommendations).toHaveLength(1);
    expect(recommendations[0]).toMatchObject({
      type: 'upgrade',
      to: '1.5.0',
      priority: 'high',
      confidence: 'high',
    });
    expect(recommendations[0]!.resolves).toHaveLength(3);
    expect(recommendations[0]!.steps).toHaveLength(3);
  });

  it('goes along with a major upgrade that is needed anyway', async () => {
    const { recommendations } = await analyse({
      packages: { 'p@1.0.0': ['1.0.0', '1.5.0', '2.0.0'], 'v@1.0.0': ['1.0.0', '1.1.0'] },
      edges: [
        ['.', 'p@1.0.0', '1.0.0'],
        ['p@1.0.0', 'v@1.0.0', '1.0.0'],
      ],
      vulnerable: { 'p@1.0.0': [{ fixed: '2.0.0' }], 'v@1.0.0': [{ fixed: '1.1.0' }] },
      requires: { 'p@1.5.0': { v: '^1.1.0' }, 'p@2.0.0': { v: '^1.1.0' } },
    });
    expect(recommendations.map((r) => [r.type, r.to, r.resolves.length])).toEqual([
      ['upgrade', '2.0.0', 2],
    ]);
  });

  it('accepts a parent that asks for something newer than the fix', async () => {
    const {
      recommendations: [r],
    } = await analyse({
      packages: { 'p@1.0.0': ['1.0.0', '1.5.0'], 'v@1.0.0': ['1.0.0', '1.1.0', '1.2.3'] },
      edges: [
        ['.', 'p@1.0.0', '1.0.0'],
        ['p@1.0.0', 'v@1.0.0', '1.0.0'],
      ],
      vulnerable: { 'v@1.0.0': [{ fixed: '1.1.0' }] },
      requires: { 'p@1.5.0': { v: '~1.2.0' } },
    });
    expect(r).toMatchObject({ type: 'parent-upgrade', confidence: 'high' });
    expect(r!.steps[1]).toBe('Then refresh v 1.0.0 → 1.2.3');
    expect(r!.evidence.at(-1)!.statement).toBe('No advisory applies to v 1.2.3');
  });

  it('does not let nested copies stand in the way of routine updates', async () => {
    const { recommendations } = await analyse({
      packages: { 'a@1.0.0': ['1.0.0', '1.1.0'], 'b@1.0.0': ['1.0.0'] },
      edges: [
        ['.', 'a@1.0.0', '1.0.0'],
        ['.', 'b@1.0.0', '*'],
        ['b@1.0.0', 'a@1.0.0', '1.0.0'],
      ],
    });
    expect(recommendations.map((r) => [r.type, r.to])).toEqual([['upgrade', '1.1.0']]);
  });

  it('falls back to an override when parents are stuck', async () => {
    const {
      recommendations: [r],
    } = await analyse({
      packages,
      edges,
      vulnerable: { 'v@1.0.0': [{ fixed: '1.1.0' }] },
      requires: { 'q@1.1.0': { v: '~1.0.0' } },
    });
    expect(r).toMatchObject({ type: 'override', breaking: 'possible', confidence: 'medium' });
    expect(r!.steps[0]).toContain('"overrides": { "v": "1.1.0" }');
  });

  it('looks up requirements that the lockfile omits', async () => {
    const spec: Spec = {
      packages,
      edges: [edges[0]!, edges[1]!, ['q@1.0.0', 'v@1.0.0']],
      vulnerable: { 'v@1.0.0': [{ fixed: '1.1.0' }] },
    };
    expect(
      (await analyse({ ...spec, requires: { 'q@1.0.0': { v: '^1.0.0' } } })).recommendations[0],
    ).toMatchObject({ type: 'refresh-lockfile', confidence: 'high' });
    expect(
      (await analyse({ ...spec, requires: { 'q@1.0.0': { v: '1.0.0' } } })).recommendations[0]!
        .type,
    ).toBe('override');
    expect((await analyse(spec)).recommendations[0]!.confidence).toBe('medium');
  });

  it('pins nested Maven artifacts, which never move on their own', async () => {
    const {
      recommendations: [r],
    } = await analyse({
      ecosystem: 'maven',
      packages: { 'g:p@1.0': ['1.0'], 'g:v@1.0': ['1.0', '1.1'] },
      edges: [
        ['.', 'g:p@1.0', '1.0'],
        ['g:p@1.0', 'g:v@1.0', '1.0'],
      ],
      vulnerable: { 'g:v@1.0': [{ fixed: '1.1' }] },
    });
    expect(r).toMatchObject({ type: 'override' });
    expect(r!.steps[0]).toContain('dependencyManagement');
  });

  it('knows which tools cannot override', () => {
    expect(overrideInstructions('cargo', 'x', '1')).toBeNull();
    expect(overrideInstructions('pnpm', 'x', '1')).toContain('pnpm');
  });
});

describe('other advice', () => {
  const finding = (type: Finding['type'], dependency: string, title = type): Finding => ({
    id: `${type}|${dependency}`,
    type,
    basis: 'verified',
    severity: 'medium',
    title,
    description: '',
    dependency,
    evidence: [{ statement: title, provenance }],
  });

  it('puts malware removal first', async () => {
    const { recommendations } = await analyse({
      packages: { 'a@1.0.0': ['1.0.0', '1.0.1'], 'b@1.0.0': ['1.0.0', '1.0.1'] },
      edges: [
        ['.', 'a@1.0.0', '*'],
        ['.', 'b@1.0.0', '*'],
      ],
      vulnerable: {
        'a@1.0.0': [{ fixed: '1.0.1', severity: 'critical' }],
        'b@1.0.0': [{ fixed: null, malicious: true, severity: 'critical' }],
      },
    });
    expect(recommendations.map((r) => `${r.priority} ${r.type} ${r.dependency}`)).toEqual([
      'urgent remove npm:b@1.0.0',
      'urgent refresh-lockfile npm:a@1.0.0',
    ]);
  });

  it('suggests maintained alternatives with their health', async () => {
    const spec: Spec = {
      packages: { 'request@2.88.2': ['2.88.2'] },
      edges: [['.', 'request@2.88.2', '^2.88.2']],
      findings: [finding('deprecated', 'npm:request@2.88.2', 'request is deprecated')],
      profiles: {
        request: {
          deprecated: { value: 'request has been deprecated, use got instead', provenance },
        },
      },
    };
    const first = await analyse(spec);
    const names = alternativeNames(first.input);
    expect(names[0]).toEqual({ ecosystem: 'npm', name: 'got' });
    const {
      recommendations: [r],
    } = await analyse({
      ...spec,
      extra: {
        alternatives: new Map(
          names.map((n) => [
            `npm:${n.name}`,
            { exists: n.name === 'got', health: { ...health, overall: 90 } },
          ]),
        ),
      },
    });
    expect(r).toMatchObject({
      type: 'replace',
      confidence: 'high',
      alternatives: [
        { name: 'got', note: 'Named in the deprecation notice; health 90 compared with 50' },
      ],
    });
  });

  it('admits when it knows no alternative', async () => {
    const {
      recommendations: [r],
    } = await analyse({
      ecosystem: 'cargo',
      packages: { 'x@1.0.0': ['1.0.0'] },
      edges: [['.', 'x@1.0.0', '1']],
      findings: [finding('unmaintained', 'cargo:x@1.0.0')],
    });
    expect(r).toMatchObject({
      type: 'replace',
      confidence: 'low',
      alternatives: [],
      rationale: expect.stringContaining('knows of no documented replacement'),
    });
  });

  it('suggests removals for unused and built-in packages', async () => {
    const { recommendations } = await analyse({
      packages: { 'left-pad@1.3.0': ['1.3.0'], 'zzz@1.0.0': ['1.0.0'], 'y@1.0.0': ['1.0.0'] },
      edges: [
        ['.', 'left-pad@1.3.0', '*'],
        ['.', 'zzz@1.0.0', '*'],
        ['zzz@1.0.0', 'y@1.0.0', '*'],
      ],
      extra: { unused: [{ name: 'zzz', directory: '', filesSearched: 12 }] },
    });
    expect(recommendations.map((r) => [r.type, r.dependency, r.confidence])).toEqual([
      ['remove', 'npm:left-pad@1.3.0', 'medium'],
      ['remove', 'npm:zzz@1.0.0', 'medium'],
    ]);
    expect(recommendations[1]!.rationale).toContain('1 transitive package.');
  });

  it('finds copies that an installed version could replace', async () => {
    const { recommendations } = await analyse({
      packages: {
        'a@1.0.0': ['1.0.0'],
        'd@1.0.0': ['1.0.0'],
        'd@1.2.0': ['1.2.0'],
        'd@2.0.0': ['2.0.0'],
      },
      edges: [
        ['.', 'a@1.0.0', '*'],
        ['a@1.0.0', 'd@1.0.0', '^1.0.0'],
        ['.', 'd@1.2.0', '^1.2.0'],
        ['a@1.0.0', 'd@2.0.0', '^2.0.0'],
      ],
    });
    expect(recommendations.filter((r) => r.type === 'deduplicate')).toMatchObject([
      { from: '1.0.0', to: '1.2.0', title: 'Remove 1 duplicate copy of d' },
    ]);
  });

  it('lists routine updates for direct dependencies only', async () => {
    const { recommendations } = await analyse({
      packages: { 'a@1.0.0': ['1.0.0', '1.3.0', '2.0.0'], 'b@1.0.0': ['1.0.0', '1.1.0'] },
      edges: [
        ['.', 'a@1.0.0', '^1.0.0'],
        ['a@1.0.0', 'b@1.0.0', '^1.0.0'],
      ],
    });
    expect(recommendations).toMatchObject([
      { type: 'refresh-lockfile', to: '1.3.0', priority: 'low' },
    ]);
  });
});

describe('knowledge about replacements', () => {
  it('reads the community manifests', () => {
    expect(findAlternatives('left-pad')?.alternatives[0]).toMatchObject({
      name: null,
      note: expect.stringContaining('padStart'),
    });
    expect(findAlternatives('constructor')).toBeNull();
  });

  it.each([
    ['this package has been replaced by @scope/new-pkg', '@scope/new-pkg'],
    ['Please use `undici` instead', 'undici'],
    ['Moved to foo-bar.', 'foo-bar'],
    ['Use the native fetch API', null],
    ['Please upgrade to v7 or higher', null],
    ['no longer supported', null],
    ['use it instead', null],
  ])('%s → %s', (message, expected) => expect(successorFromMessage(message)).toBe(expected));
});
