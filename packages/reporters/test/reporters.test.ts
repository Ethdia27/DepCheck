import {
  assessLicense,
  type DependencyReport,
  diffReports,
  type ScanReport,
  ScanReportSchema,
  type Vulnerability,
} from '@depcheck/core';
import {
  escapeMarkdown,
  render,
  renderHtml,
  renderMarkdown,
  renderSarif,
  renderTerminal,
} from '@depcheck/reporters';
import { describe, expect, it } from 'vitest';

const provenance = {
  source: 'npm-registry',
  url: 'https://registry.npmjs.org/a',
  fetchedAt: '2026-06-01T00:00:00.000Z',
  cached: false,
};
const dependency = (
  name: string,
  version: string,
  extra: Partial<DependencyReport> = {},
): DependencyReport => ({
  key: `npm:${name}@${version}`,
  purl: `pkg:npm/${name}@${version}`,
  ecosystem: 'npm',
  name,
  version,
  source: { type: 'registry' },
  direct: true,
  depth: 1,
  scopes: ['production'],
  devOnly: false,
  importers: ['project:.'],
  path: ['project:.', `npm:${name}@${version}`],
  dependencyCount: 0,
  dependentCount: 0,
  latest: '9.0.0',
  latestCompatible: version,
  updateType: 'major',
  publishedAt: null,
  license: assessLicense('MIT'),
  maintainers: [],
  repository: 'https://github.com/a/a',
  metrics: [{ id: 'stars', label: 'Stars', value: 3, provenance }],
  health: {
    overall: 70,
    confidence: 0.8,
    confidenceLevel: 'high',
    adjustments: [],
    categories: [
      {
        category: 'security',
        score: 70,
        confidence: 1,
        weight: 30,
        signals: [
          { id: 's', label: 'Signal', score: 70, weight: 1, explanation: 'because', evidence: [] },
        ],
      },
    ],
  },
  gaps: [],
  ...extra,
});
const vulnerability = (
  key: string,
  id: string,
  extra: Partial<Vulnerability> = {},
): Vulnerability => ({
  id,
  aliases: [],
  summary: 'Something | bad\n<img src=x onerror=alert(1)> @everyone',
  severity: 'high',
  cvss: { score: 8.1, vector: 'CVSS:3.1/AV:N', version: '3.1' },
  cwes: [],
  malicious: false,
  dependency: key,
  affectedRanges: ['< 2'],
  fixedVersions: ['2.0.0'],
  recommendedVersion: '2.0.0',
  references: ['javascript:alert(1)', 'https://example.com/a'],
  paths: [['project:.', key]],
  sources: [provenance],
  ...extra,
});
function report(
  dependencies: DependencyReport[],
  vulnerabilities: Vulnerability[] = [],
  extra: Partial<ScanReport> = {},
): ScanReport {
  return ScanReportSchema.parse({
    schemaVersion: 1,
    id: 'r1',
    generatedAt: '2026-06-01T00:00:00.000Z',
    durationMs: 1,
    tool: { name: 'depcheck', version: '0.1.0' },
    project: { name: 'shop', version: '1.0.0' },
    snapshots: [
      {
        ecosystem: 'npm',
        packageManager: 'npm',
        resolution: 'lockfile',
        importers: [{ id: 'project:.', name: 'shop', path: '.' }],
        unresolved: [],
        warnings: [{ code: 'x', message: 'careful' }],
        files: [
          { path: 'package-lock.json', parser: 'package-lock', kind: 'lockfile', sha256: '' },
          { path: 'package.json', parser: 'package-json', kind: 'manifest', sha256: '' },
        ],
      },
    ],
    summary: {
      dependencies: dependencies.length,
      direct: dependencies.length,
      transitive: 0,
      vulnerabilities: { critical: 0, high: vulnerabilities.length, medium: 0, low: 0, unknown: 0 },
      vulnerableDependencies: vulnerabilities.length,
      malicious: 0,
      outdated: 1,
      deprecated: 0,
      unmaintained: 0,
      licenseIssues: 0,
      healthScore: 70,
      healthConfidence: 0.8,
    },
    dependencies,
    edges: [],
    vulnerabilities,
    findings: [],
    recommendations: [
      {
        id: 'rec',
        type: 'upgrade',
        priority: 'high',
        dependency: dependencies[0]?.key ?? '',
        title: 'Upgrade a',
        rationale: 'Because',
        alternatives: [],
        steps: ['Do it'],
        breaking: 'likely',
        resolves: [],
        confidence: 'high',
        evidence: [{ statement: 'Fact', provenance }],
        requiresApproval: true,
      },
    ],
    policy: {
      status: vulnerabilities.length > 0 ? 'fail' : 'pass',
      violations: vulnerabilities.map((v) => ({
        rule: 'vulnerabilities',
        level: 'error',
        message: v.summary,
        dependency: v.dependency,
        findingId: `vulnerability|${v.dependency}|${v.id}`,
      })),
      suppressed: [],
      notices: [],
    },
    sources: [],
    attributions: [{ source: 'OSV', license: 'CC-BY-4.0', url: 'https://osv.dev' }],
    ...extra,
  });
}
const a1 = dependency('a', '1.0.0');
const vulnerable = report([a1], [vulnerability(a1.key, 'GHSA-1')]);

describe('untrusted package data', () => {
  it('cannot inject markup or scripts into HTML', () => {
    const evil = '</script><script>alert(1)</script>';
    const html = renderHtml(
      report(
        [
          dependency('a', '1.0.0', {
            license: assessLicense(evil),
            repository: 'javascript:alert(1)',
            gaps: [{ field: evil, source: 'x', reason: 'not-found' }],
          }),
        ],
        [vulnerability(a1.key, 'GHSA-1')],
      ),
    );
    expect(html).not.toContain('<script>alert(1)');
    expect(html).not.toContain('<img src=x');
    expect(html).not.toMatch(/href="javascript:/i);
    expect(html).not.toContain('"javascript:');
    expect(html.match(/<\/script>/g)).toHaveLength(2);
    expect(html).toContain("default-src 'none'");
    expect(html).not.toMatch(/<(?:link|img|iframe)\b|src="http/);
  });

  it('cannot break Markdown tables, mention people or add links', () => {
    const text = renderMarkdown(vulnerable);
    const row = text.split('\n').find((l) => l.includes('GHSA-1'))!;
    expect(row).toContain('Something \\| bad \\<img src=x');
    expect(text).not.toContain('@everyone');
    expect(escapeMarkdown('[x](https://evil.example)')).not.toContain('](https://');
  });

  it('cannot send control sequences to a terminal', () => {
    const text = renderTerminal(
      report([a1], [vulnerability(a1.key, 'GHSA-1', { summary: '\u001b[2Jgone' })]),
      { color: false },
    );
    expect(text).not.toContain('\u001b');
    expect(text).toContain('HIGH');
  });
});

describe('formats', () => {
  it('round-trips JSON through the schema', () => {
    expect(ScanReportSchema.parse(JSON.parse(render(vulnerable, 'json')))).toEqual(vulnerable);
  });

  it('writes SARIF that points at the manifest', () => {
    const sarif = JSON.parse(renderSarif(vulnerable));
    const [run] = sarif.runs;
    expect(sarif.version).toBe('2.1.0');
    expect(run.tool.driver.rules).toMatchObject([{ id: 'vulnerabilities' }]);
    expect(run.results[0]).toMatchObject({
      ruleId: 'vulnerabilities',
      ruleIndex: 0,
      level: 'error',
      properties: { 'security-severity': '8.1' },
      locations: [{ physicalLocation: { artifactLocation: { uri: 'package.json' } } }],
    });
    expect(JSON.parse(renderSarif(vulnerable)).runs[0].results[0].partialFingerprints).toEqual(
      run.results[0].partialFingerprints,
    );
  });

  it('never lets a failed advisory check look like a clean result', () => {
    const failed = report([a1], [], {
      sources: [
        {
          source: 'osv',
          status: 'failed',
          requests: 1,
          cacheHits: 0,
          detail: '1 packages not checked',
        },
      ],
    });
    expect(renderTerminal(failed, { color: false })).not.toContain('No known advisories');
    expect(renderTerminal(failed, { color: false })).toContain('could not be fully checked');
    expect(renderMarkdown(failed)).toContain('could not be fully checked');
    expect(renderHtml(failed)).toContain('the check is incomplete');
    expect(renderTerminal(report([a1]), { color: false })).toContain('No known advisories');

    const unresolved = report([a1]);
    unresolved.snapshots[0]!.unresolved = [
      { from: 'project:.', name: 'b', range: '^1', scope: 'production', reason: 'no lockfile' },
    ];
    expect(renderTerminal(unresolved, { color: false })).not.toContain('No known advisories');
    expect(renderTerminal(unresolved, { color: false })).toContain('1 requirement without');
    expect(renderMarkdown(unresolved)).toContain('could not be fully checked');
    expect(renderHtml(unresolved)).toContain('the check is incomplete');
  });

  it('stays below the comment limit of GitHub', () => {
    const many = Array.from({ length: 900 }, (_, i) =>
      vulnerability(a1.key, `GHSA-${i}`, { summary: 'x'.repeat(110) }),
    );
    const text = renderMarkdown(report([a1], many), { limit: 900 });
    expect(text.length).toBeLessThan(65_536);
    expect(text).toContain('Shortened');
  });
});

describe('comparison', () => {
  it('reports what a change introduces, fixes and leaves alone', () => {
    const a2 = dependency('a', '1.5.0');
    const b = dependency('b', '1.0.0');
    const after = report(
      [a2, b],
      [vulnerability(a2.key, 'GHSA-1'), vulnerability(b.key, 'GHSA-2')],
    );
    const before = report(
      [a1, dependency('c', '1.0.0')],
      [vulnerability(a1.key, 'GHSA-1'), vulnerability('npm:c@1.0.0', 'GHSA-3')],
    );
    const diff = diffReports(before, after);
    expect(diff.changes.map((c) => [c.name, c.kind, c.from, c.to])).toEqual([
      ['a', 'upgraded', ['1.0.0'], ['1.5.0']],
      ['b', 'added', [], ['1.0.0']],
      ['c', 'removed', ['1.0.0'], []],
    ]);
    // Still affected after the bump, so it is neither new nor fixed.
    expect(diff.newVulnerabilities.map((v) => v.id)).toEqual(['GHSA-2']);
    expect(diff.fixedVulnerabilities.map((v) => v.id)).toEqual(['GHSA-3']);
    expect(diff.newViolations).toHaveLength(1);

    const text = renderMarkdown(after, { baseline: before });
    expect(text).toContain('### New advisories');
    expect(text).toContain('Resolves 1 advisory: GHSA-3');
    expect(text).not.toMatch(/GHSA-1\b/);
    expect(renderMarkdown(before, { baseline: before })).toContain('No dependency changes');
  });
});
