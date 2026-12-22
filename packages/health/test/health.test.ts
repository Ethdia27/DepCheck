import {
  assessLicense,
  type PackageProfile,
  type PublishedVersion,
  parseConfig,
  type RepositoryActivity,
  sourced,
  type UserConfig,
  type Vulnerability,
} from '@depcheck/core';
import {
  curve,
  findIssues,
  findSuspiciousSignals,
  type HealthInput,
  imitatedPackage,
  isNearMiss,
  latestCompatible,
  scoreHealth,
} from '@depcheck/health';
import { describe, expect, it } from 'vitest';

const now = new Date('2026-06-01T00:00:00Z');
const provenance = { source: 'test', fetchedAt: now.toISOString(), cached: false };
const daysAgo = (days: number) => new Date(now.getTime() - days * 86_400_000).toISOString();
const health = (config: UserConfig['health'] = {}) => parseConfig({ health: config }).health;

const activity = (partial: Partial<RepositoryActivity> = {}): RepositoryActivity => ({
  url: 'https://github.com/a/b',
  archived: false,
  stars: 5000,
  forks: 100,
  windowDays: 90,
  commits: 40,
  activeContributors: 6,
  issuesOpened: 10,
  issuesClosed: 9,
  pullRequestsOpened: 5,
  pullRequestsMerged: 5,
  openIssues: 20,
  capped: false,
  ...partial,
});
const releases = (...items: [string, number, Partial<PublishedVersion>?][]): PublishedVersion[] =>
  items.map(([version, age, extra]) => ({
    version,
    publishedAt: daysAgo(age),
    hasInstallScript: false,
    ...extra,
  }));
const HISTORY = releases(
  ['1.0.0', 1500],
  ['1.1.0', 1200],
  ['1.2.0', 900],
  ['1.3.0', 600],
  ['1.4.0', 300],
  ['1.5.0', 30],
);

function profile(partial: Partial<PackageProfile> = {}, versions = HISTORY): PackageProfile {
  return {
    ecosystem: 'npm',
    name: 'widget',
    versions: sourced(versions, provenance),
    latest: sourced(versions.at(-1)!.version, provenance),
    license: sourced('MIT', provenance),
    maintainers: sourced(['a', 'b', 'c'], provenance),
    repository: sourced('https://github.com/a/b', provenance),
    downloads: sourced({ recent: 5_000_000, periodDays: 28, trend: 0.02 }, provenance),
    activity: sourced(activity(), provenance),
    gaps: [],
    ...partial,
  };
}
function input(partial: Partial<HealthInput> = {}): HealthInput {
  return {
    key: 'npm:widget@1.5.0',
    ecosystem: 'npm',
    name: 'widget',
    version: '1.5.0',
    source: { type: 'registry' },
    profile: profile(),
    license: assessLicense('MIT'),
    vulnerabilities: [],
    securityChecked: true,
    notices: [],
    conflicts: [],
    dependencyCount: 2,
    now,
    ...partial,
  };
}
const vulnerability = (partial: Partial<Vulnerability> = {}): Vulnerability => ({
  id: 'GHSA-1',
  aliases: [],
  summary: 'Bad thing',
  severity: 'critical',
  cwes: [],
  malicious: false,
  dependency: 'npm:widget@1.5.0',
  affectedRanges: ['< 2.0.0'],
  fixedVersions: ['2.0.0'],
  recommendedVersion: '2.0.0',
  references: [],
  paths: [],
  sources: [provenance],
  ...partial,
});
const category = (score: ReturnType<typeof scoreHealth>, name: string) =>
  score.categories.find((c) => c.category === name)!;
const signal = (score: ReturnType<typeof scoreHealth>, id: string) =>
  score.categories.flatMap((c) => c.signals).find((s) => s.id === id);
const types = (i: HealthInput) => findIssues(i, health()).map((f) => f.type);

describe('scoring', () => {
  it('rates a well-kept package highly, with high confidence', () => {
    const score = scoreHealth(input(), health());
    expect(score.overall).toBeGreaterThanOrEqual(90);
    expect(score.confidenceLevel).toBe('high');
    expect(score.adjustments).toEqual([]);
    for (const c of score.categories) for (const s of c.signals) expect(s.explanation).not.toBe('');
  });

  it('separates missing data from bad data', () => {
    const { profile: _none, ...rest } = input();
    const unknown = scoreHealth({ ...rest, securityChecked: false }, health());
    expect(category(unknown, 'security')).toMatchObject({ score: null, confidence: 0 });
    expect(category(unknown, 'ecosystem').score).toBeNull();
    expect(unknown.confidenceLevel).toBe('insufficient');
    expect(unknown.overall).toBeNull();

    const partly = scoreHealth(
      input({
        profile: {
          ...profile(),
          activity: undefined,
          downloads: undefined,
        } as unknown as PackageProfile,
      }),
      health(),
    );
    const full = scoreHealth(input(), health());
    expect(partly.confidence).toBeLessThan(full.confidence);
    expect(Math.abs(partly.overall! - full.overall!)).toBeLessThan(5);
  });

  it('caps the overall score for serious advisories and says so', () => {
    const critical = scoreHealth(input({ vulnerabilities: [vulnerability()] }), health());
    expect(critical.overall).toBe(30);
    expect(critical.adjustments).toEqual([{ reason: 'Affected by a critical advisory', cap: 30 }]);
    expect(
      scoreHealth(input({ vulnerabilities: [vulnerability({ malicious: true })] }), health())
        .overall,
    ).toBe(0);
    const { profile: _none, ...bare } = input({ vulnerabilities: [vulnerability()] });
    expect(scoreHealth(bare, health()).overall).toBe(30);
  });

  it('does not punish quiet or little-used packages as if they were unsafe', () => {
    const quiet = input({
      version: '1.0.0',
      profile: profile(
        {
          activity: sourced(
            activity({
              commits: 0,
              activeContributors: 0,
              issuesOpened: 0,
              issuesClosed: 0,
              pullRequestsOpened: 0,
              pullRequestsMerged: 0,
            }),
            provenance,
          ),
          downloads: sourced({ recent: 40, periodDays: 28 }, provenance),
        },
        releases(['0.9.0', 2200], ['1.0.0', 2000]),
      ),
    });
    const score = scoreHealth(quiet, health());
    expect(category(score, 'security').score).toBeGreaterThan(90);
    expect(signal(score, 'adoption')?.score).toBe(50);
    expect(score.overall).toBeGreaterThan(60);
    expect(types(quiet)).toEqual(['inactive']);
    expect(findIssues(quiet, health())[0]).toMatchObject({ basis: 'heuristic', severity: 'low' });
  });

  it('gives an old release the benefit of an active repository', () => {
    const stable = input({
      version: '1.0.0',
      profile: profile({}, releases(['0.9.0', 2200], ['1.0.0', 2000])),
    });
    expect(signal(scoreHealth(stable, health()), 'release-recency')).toMatchObject({ score: 60 });
    expect(types(stable)).toEqual([]);
  });

  it('respects configured weights, signal overrides and thresholds', () => {
    const old = input({ version: '1.0.0' });
    const only = scoreHealth(
      old,
      health({
        weights: {
          security: 0,
          maintenance: 0,
          reliability: 0,
          compatibility: 1,
          license: 0,
          ecosystem: 0,
        },
      }),
    );
    expect(only.overall).toBe(category(only, 'compatibility').score);
    expect(
      signal(scoreHealth(old, health({ signalWeights: { freshness: 0 } })), 'freshness'),
    ).toBeUndefined();
    const strict = scoreHealth(
      input(),
      health({ thresholds: { freshReleaseDays: 1, staleReleaseDays: 20 } }),
    );
    expect(signal(strict, 'release-recency')!.score).toBeLessThan(
      signal(scoreHealth(input(), health()), 'release-recency')!.score!,
    );
  });

  it('scores licences and distinguishes undeclared from uncollected', () => {
    const at = (i: HealthInput) => category(scoreHealth(i, health()), 'license').score;
    expect(at(input({ license: assessLicense('AGPL-3.0-only') }))).toBe(25);
    expect(at(input({ license: assessLicense(null) }))).toBe(20);
    const uncollected = profile({
      gaps: [{ field: 'license', source: 'x', reason: 'limit-reached' }],
    });
    expect(at(input({ license: assessLicense(null), profile: uncollected }))).toBeNull();
    expect(at(input({ license: assessLicense('My own terms v1') }))).toBeNull();
  });

  it('interpolates curves', () => {
    const points = [
      [0, 0],
      [10, 100],
    ] as const;
    expect([-5, 0, 5, 10, 50].map((x) => curve(x, points))).toEqual([0, 0, 50, 100, 100]);
  });
});

describe('findings', () => {
  it('reports facts from registries and advisories as verified', () => {
    const findings = findIssues(
      input({
        version: '1.4.0',
        key: 'npm:widget@1.4.0',
        vulnerabilities: [vulnerability(), vulnerability({ id: 'MAL-1', malicious: true })],
        profile: profile({
          deprecated: sourced('use gadget', provenance),
          activity: sourced(activity({ archived: true }), provenance),
        }),
        license: assessLicense('GPL-3.0-only'),
        conflicts: [{ type: 'unmet-peer', message: 'requires ^2 but 1.4.0 is installed' }],
        endOfLife: {
          product: 'widget',
          cycle: '1',
          endsAt: '2026-08-01',
          ended: false,
          provenance,
        },
        source: { type: 'git', url: 'git+https://x' },
        hasInstallScript: true,
        notices: [{ kind: 'unmaintained', id: 'RUSTSEC-1', summary: 'gone', provenance }],
      }),
      health(),
    );
    expect(findings.map((f) => f.type)).toEqual([
      'vulnerability',
      'malicious',
      'deprecated',
      'unmaintained',
      'unmaintained',
      'end-of-life',
      'outdated',
      'license',
      'conflict',
      'install-script',
      'non-registry-source',
    ]);
    expect(findings.every((f) => f.basis === 'verified' && f.evidence.length > 0)).toBe(true);
    expect(new Set(findings.map((f) => f.id)).size).toBe(findings.length);
  });

  it('separates a deprecated version from a deprecated package', () => {
    const versions = releases(['1.0.0', 900, { deprecated: 'broken build' }], ['1.1.0', 30]);
    const findings = findIssues(
      input({ version: '1.0.0', profile: profile({}, versions) }),
      health(),
    );
    expect(findings.find((f) => f.type === 'deprecated')).toMatchObject({
      severity: 'low',
      title: 'widget@1.0.0 is deprecated',
    });
  });

  it('reports yanked versions', () => {
    const versions = releases(
      ['1.0.0', 900, { yanked: true, deprecated: 'leaked key' }],
      ['1.1.0', 30],
    );
    expect(
      findIssues(input({ version: '1.0.0', profile: profile({}, versions) }), health())[0],
    ).toMatchObject({ type: 'yanked', description: 'leaked key' });
  });
});

describe('suspicious release patterns', () => {
  const signals = (versions: PublishedVersion[], partial: Partial<HealthInput> = {}) =>
    findSuspiciousSignals(
      input({ version: versions.at(-1)!.version, profile: profile({}, versions), ...partial }),
    ).map((s) => s.id);
  const base = (extra: Partial<PublishedVersion> = {}) =>
    releases(
      ...([1000, 900, 800, 700, 600] as const).map(
        (age, i): [string, number, Partial<PublishedVersion>] => [`1.${i}.0`, age, extra],
      ),
    );

  it('stays quiet about ordinary releases', () => {
    expect(signals(HISTORY)).toEqual([]);
  });
  it('notices a new install script, publisher or missing provenance', () => {
    const before = base({ publisher: 'ann', hasAttestation: true });
    const after = releases([
      '1.9.0',
      10,
      { publisher: 'eve', hasInstallScript: true, hasAttestation: false },
    ]);
    expect(signals([...before, ...after])).toEqual([
      'new-install-script',
      'new-publisher',
      'lost-provenance',
    ]);
  });
  it('lets old releases rest', () => {
    const versions = [
      ...base({ publisher: 'ann' }),
      ...releases(['1.9.0', 400, { publisher: 'eve', hasInstallScript: true }]),
    ];
    expect(signals(versions)).toEqual([]);
  });
  it('notices revived packages, very fresh releases and version jumps', () => {
    expect(
      signals(
        [...base(), ...releases(['1.9.0', -200 + 210])].filter(
          (v) => v.version !== '1.4.0' && v.version !== '1.3.0',
        ),
      ),
    ).toEqual(['revived-package']);
    expect(signals([...HISTORY, ...releases(['1.6.0', 0.2])])).toEqual(['very-recent-release']);
    expect(signals([...HISTORY, ...releases(['99.0.0', 10])])).toEqual(['version-jump']);
  });
  it('asks about look-alike names unless the package is established', () => {
    const fresh = releases(['1.0.0', 20]);
    const obscure = profile(
      { downloads: sourced({ recent: 300, periodDays: 28 }, provenance) },
      fresh,
    );
    expect(signals(fresh, { name: 'expres', profile: obscure })).toEqual(['similar-name']);
    expect(signals(fresh, { name: 'expres' })).toEqual([]);
    expect(
      findSuspiciousSignals(input({ name: 'expres', version: '1.0.0', profile: obscure }))[0]
        ?.description,
    ).toContain('not express');
  });
  it('compares names', () => {
    expect(
      [
        ['lodash', 'lodahs'],
        ['lodash', 'lodas'],
        ['lodash', 'lodashs'],
        ['lodash', 'l0dash'],
      ].every(([a, b]) => isNearMiss(a!, b!)),
    ).toBe(true);
    expect(isNearMiss('lodash', 'lodash')).toBe(false);
    expect(isNearMiss('lodash', 'ledger')).toBe(false);
    expect(imitatedPackage('npm', 'cross_env')).toBe('cross-env');
    expect(imitatedPackage('npm', 'lodash')).toBeNull();
    expect(imitatedPackage('maven', 'anything')).toBeNull();
  });
});

it('finds the newest compatible release', () => {
  const versions = releases(
    ['1.0.0', 5],
    ['1.9.0', 4],
    ['1.10.0-beta.1', 3],
    ['1.9.5', 2, { yanked: true }],
    ['2.0.0', 1],
  );
  expect(latestCompatible(input({ version: '1.0.0', profile: profile({}, versions) }))).toBe(
    '1.9.0',
  );
});
