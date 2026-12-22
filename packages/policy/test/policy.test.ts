import {
  assessLicense,
  type DependencyReport,
  type Finding,
  parseConfig,
  type UserConfig,
  type Vulnerability,
} from '@depcheck/core';
import { evaluatePolicy, matchesPackage, parsePackagePattern } from '@depcheck/policy';
import { describe, expect, it } from 'vitest';

const now = new Date('2026-06-01T12:00:00Z');
const dependency = (name: string, partial: Partial<DependencyReport> = {}): DependencyReport => ({
  key: `npm:${name}@1.0.0`,
  purl: '',
  ecosystem: 'npm',
  name,
  version: '1.0.0',
  source: { type: 'registry' },
  direct: true,
  depth: 1,
  scopes: ['production'],
  devOnly: false,
  importers: [],
  path: [],
  dependencyCount: 0,
  dependentCount: 0,
  latest: '1.0.0',
  latestCompatible: '1.0.0',
  updateType: 'none',
  publishedAt: null,
  license: assessLicense('MIT'),
  maintainers: [],
  repository: null,
  metrics: [],
  gaps: [],
  health: {
    overall: 80,
    confidence: 0.9,
    confidenceLevel: 'high',
    categories: [],
    adjustments: [],
  },
  ...partial,
});
const vulnerability = (name: string, partial: Partial<Vulnerability> = {}): Vulnerability => ({
  id: 'GHSA-1',
  aliases: ['CVE-1'],
  summary: 'Bad',
  severity: 'high',
  cwes: [],
  malicious: false,
  dependency: `npm:${name}@1.0.0`,
  affectedRanges: [],
  fixedVersions: ['1.0.1'],
  recommendedVersion: '1.0.1',
  references: [],
  paths: [],
  sources: [{ source: 't', fetchedAt: '', cached: false }],
  ...partial,
});
const finding = (type: Finding['type'], name: string, partial: Partial<Finding> = {}): Finding => ({
  id: `${type}|npm:${name}@1.0.0`,
  type,
  basis: 'verified',
  severity: 'medium',
  title: `${name} ${type}`,
  description: '',
  dependency: `npm:${name}@1.0.0`,
  evidence: [],
  ...partial,
});
function run(
  input: {
    dependencies?: DependencyReport[];
    vulnerabilities?: Vulnerability[];
    findings?: Finding[];
  },
  config: UserConfig = {},
) {
  return evaluatePolicy(
    { dependencies: [], vulnerabilities: [], findings: [], now, ...input },
    parseConfig(config),
  );
}
const brief = (r: ReturnType<typeof run>) => r.violations.map((v) => `${v.level} ${v.rule}`);

describe('rules', () => {
  it('passes a clean project', () => {
    expect(run({ dependencies: [dependency('a')] })).toEqual({
      status: 'pass',
      violations: [],
      suppressed: [],
      notices: [],
    });
  });

  it('blocks severe advisories, warns about lesser ones and always blocks malware', () => {
    const dependencies = [dependency('a')];
    expect(run({ dependencies, vulnerabilities: [vulnerability('a')] }).status).toBe('fail');
    expect(
      brief(run({ dependencies, vulnerabilities: [vulnerability('a', { severity: 'medium' })] })),
    ).toEqual(['warn vulnerabilities']);
    expect(
      brief(
        run(
          { dependencies, vulnerabilities: [vulnerability('a', { malicious: true })] },
          { rules: { vulnerabilities: { level: 'off' } } },
        ),
      ),
    ).toEqual(['error malicious']);
  });

  it('supports onlyFixable and ignoreDevelopment', () => {
    const unfixable = [vulnerability('a', { recommendedVersion: null })];
    expect(
      run({ vulnerabilities: unfixable }, { rules: { vulnerabilities: { onlyFixable: true } } })
        .status,
    ).toBe('warn');
    const dependencies = [dependency('a', { devOnly: true })];
    expect(
      run(
        { dependencies, vulnerabilities: [vulnerability('a')] },
        { rules: { vulnerabilities: { ignoreDevelopment: true } } },
      ).status,
    ).toBe('pass');
  });

  it('maps findings to their rules', () => {
    const findings = (
      [
        'deprecated',
        'yanked',
        'unmaintained',
        'end-of-life',
        'suspicious-release',
        'install-script',
        'non-registry-source',
        'inactive',
      ] as const
    ).map((t) => finding(t, 'a'));
    const result = run({ dependencies: [dependency('a')], findings });
    expect(brief(result)).toEqual([
      'warn deprecated',
      'warn yanked',
      'warn unmaintained',
      'warn endOfLife',
      'warn suspiciousReleases',
      'info nonRegistrySources',
    ]);
    expect(brief(run({ findings: [finding('conflict', 'a', { severity: 'low' })] }))).toEqual([
      'info conflicts',
    ]);
  });

  it('checks release age, distance and health thresholds', () => {
    const d = dependency('a', {
      latest: '3.0.0',
      updateType: 'major',
      metrics: [
        {
          id: 'last-release',
          label: '',
          value: '2020-01-01T00:00:00Z',
          provenance: { source: 't', fetchedAt: '', cached: false },
        },
      ],
      health: {
        overall: 35,
        confidence: 0.9,
        confidenceLevel: 'high',
        adjustments: [],
        categories: [{ category: 'maintenance', score: 20, confidence: 1, weight: 1, signals: [] }],
      },
    });
    const config: UserConfig = {
      rules: { minimumHealth: { level: 'error', overall: 40, categories: { maintenance: 30 } } },
    };
    expect(brief(run({ dependencies: [d] }, config))).toEqual([
      'error minimumHealth',
      'error minimumHealth',
      'info staleRelease',
      'info outdated',
    ]);
    const unsure = { ...d, health: { ...d.health, confidence: 0.3 } };
    expect(
      brief(
        run(
          { dependencies: [unsure] },
          { rules: { minimumHealth: { level: 'error', overall: 40 } } },
        ),
      ),
    ).toEqual(['info staleRelease', 'info outdated']);
    expect(run({ dependencies: [{ ...d, direct: false }] }, config).violations).toEqual([]);
  });

  it('evaluates licences by category, allow list and deny list', () => {
    const at = (
      license: string | null,
      licenses: NonNullable<UserConfig['rules']>['licenses'] = {},
      extra: Partial<DependencyReport> = {},
    ) =>
      brief(
        run(
          { dependencies: [dependency('a', { license: assessLicense(license), ...extra })] },
          { rules: { licenses } },
        ),
      );
    expect(at('GPL-3.0-only')).toEqual(['warn licenses']);
    expect(at('MIT OR GPL-3.0-only')).toEqual([]);
    expect(at('MIT OR GPL-3.0-only', { deny: ['GPL-3.0-only'] })).toEqual([]);
    expect(at('ISC', { deny: ['ISC'], level: 'error' })).toEqual(['error licenses']);
    expect(at('ISC', { allow: ['MIT'] })).toEqual(['warn licenses']);
    expect(at('MIT', { allow: ['MIT'] })).toEqual([]);
    expect(at(null)).toEqual(['info licenses']);
    expect(
      at(null, {}, { gaps: [{ field: 'license', source: 'x', reason: 'limit-reached' }] }),
    ).toEqual([]);
    expect(at('GPL-3.0-only', {}, { devOnly: true })).toEqual([]);
  });
});

describe('exceptions', () => {
  const vulnerabilities = [vulnerability('lodash')];
  const dependencies = [dependency('lodash')];
  const withException = (exception: object) =>
    run({ dependencies, vulnerabilities }, { exceptions: [{ reason: 'accepted', ...exception }] });

  it('suppresses by advisory alias or package and keeps a record', () => {
    expect(withException({ advisory: 'CVE-1' })).toMatchObject({
      status: 'pass',
      suppressed: [{ rule: 'vulnerabilities', reason: 'accepted' }],
      notices: [],
    });
    expect(withException({ package: 'npm:lodash@<1.0.1' }).status).toBe('pass');
    expect(withException({ package: 'lodash@2.0.0' }).status).toBe('fail');
    expect(withException({ package: 'lodash', rules: ['licenses'] }).status).toBe('fail');
  });

  it('stops applying after the expiry day, and points out leftovers', () => {
    expect(withException({ advisory: 'GHSA-1', expires: '2026-06-01' }).status).toBe('pass');
    const expired = withException({ advisory: 'GHSA-1', expires: '2026-05-31' });
    expect(expired.status).toBe('fail');
    expect(expired.notices[0]).toMatch(/expired on 2026-05-31/);
    expect(withException({ package: 'react' }).notices[0]).toMatch(/matched nothing/);
  });

  it('does not let a general package exception hide malware', () => {
    const malware = {
      dependencies,
      vulnerabilities: [vulnerability('lodash', { id: 'MAL-1', malicious: true })],
    };
    expect(run(malware, { exceptions: [{ package: 'lodash', reason: 'x' }] }).status).toBe('fail');
    expect(
      run(malware, {
        exceptions: [{ package: 'lodash', rules: ['malicious'], reason: 'false positive' }],
      }).status,
    ).toBe('pass');
    expect(
      run(malware, { exceptions: [{ advisory: 'MAL-1', reason: 'false positive' }] }).status,
    ).toBe('pass');
  });

  it('parses package patterns', () => {
    expect(parsePackagePattern('@acme/ui@^1')).toEqual({ name: '@acme/ui', range: '^1' });
    expect(parsePackagePattern('maven:org.a:b@[1,2)')).toEqual({
      ecosystem: 'maven',
      name: 'org.a:b',
      range: '[1,2)',
    });
    expect(parsePackagePattern('org.a:b')).toEqual({ name: 'org.a:b' });
    expect(
      matchesPackage(parsePackagePattern('npm:@acme/*'), {
        ecosystem: 'npm',
        name: '@acme/ui',
        version: '1.0.0',
      }),
    ).toBe(true);
    expect(
      matchesPackage(parsePackagePattern('pypi:Flask_Login'), {
        ecosystem: 'pypi',
        name: 'flask-login',
        version: '1',
      }),
    ).toBe(true);
  });
});
