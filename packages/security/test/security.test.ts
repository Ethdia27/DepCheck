import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { crc32 } from 'node:zlib';
import type { PackageVersionRef, Vulnerability } from '@depcheck/core';
import {
  type Advisory,
  type AdvisorySource,
  collectAdvisories,
  EndOfLifeSource,
  eventsToIntervals,
  findCycle,
  fixesAfter,
  GitHubAdvisorySource,
  isAffected,
  NpmAuditSource,
  NuGetVulnerabilitySource,
  NvdEnricher,
  OfflineDatabase,
  OsvApiSource,
  OsvAutoSource,
  type OsvRecord,
  osvToAdvisory,
  PyPiAdvisorySource,
  parseComparatorRange,
  scoreVector,
  severityFromScore,
} from '@depcheck/security';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { fakeHttp } from '../../../test/support.js';

const provenance = { source: 'osv', fetchedAt: '2026-01-01T00:00:00Z', cached: false };
const npm = (name: string, version: string): PackageVersionRef => ({
  ecosystem: 'npm',
  name,
  version,
});

const LODASH: OsvRecord = {
  id: 'GHSA-35jh-r3h4-6jhm',
  aliases: ['CVE-2021-23337'],
  summary: 'Command Injection in lodash',
  severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H' }],
  affected: [
    {
      package: { ecosystem: 'npm', name: 'lodash' },
      ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
    },
    {
      package: { ecosystem: 'npm', name: 'lodash.template' },
      ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { last_affected: '4.5.0' }] }],
    },
  ],
  database_specific: { severity: 'HIGH', cwe_ids: ['CWE-94'] },
};

describe('affected-version analysis', () => {
  const check = (ecosystem: string, version: string, events: Record<string, string>[]) =>
    isAffected(ecosystem, version, {
      intervals: eventsToIntervals(ecosystem, events),
      versions: [],
    });

  it.each([
    ['npm', '1.0.0', [{ introduced: '0' }, { fixed: '1.0.0' }], false],
    ['npm', '0.9.9', [{ introduced: '0' }, { fixed: '1.0.0' }], true],
    ['npm', '1.0.0-rc.1', [{ introduced: '0' }, { fixed: '1.0.0' }], true],
    ['npm', '1.0.0', [{ introduced: '0' }, { last_affected: '1.0.0' }], true],
    ['npm', '99.0.0', [{ introduced: '1.0.0' }], true],
    ['npm', '0.5.0', [{ introduced: '1.0.0' }], false],
    // Backported fixes, listed out of order.
    [
      'npm',
      '2.0.5',
      [{ fixed: '2.1.0' }, { introduced: '2.0.0' }, { introduced: '1.0.0' }, { fixed: '1.4.2' }],
      true,
    ],
    [
      'npm',
      '1.4.2',
      [{ fixed: '2.1.0' }, { introduced: '2.0.0' }, { introduced: '1.0.0' }, { fixed: '1.4.2' }],
      false,
    ],
    ['pypi', '2.0rc1', [{ introduced: '1.0' }, { fixed: '2.0' }], true],
    ['pypi', '2.0.post1', [{ introduced: '1.0' }, { fixed: '2.0' }], false],
    ['maven', '2.14.1', [{ introduced: '2.0-beta9' }, { fixed: '2.15.0' }], true],
    ['maven', '2.0-beta8', [{ introduced: '2.0-beta9' }, { fixed: '2.15.0' }], false],
    ['nuget', '5.8.3.9', [{ introduced: '0' }, { fixed: '5.8.4' }], true],
    ['cargo', '0.2.9', [{ introduced: '0.0.0-0' }, { fixed: '0.2.10' }], true],
    ['npm', 'not-a-version', [{ introduced: '0' }], false],
  ] as const)('%s %s with %j → %s', (ecosystem, version, events, expected) => {
    expect(check(ecosystem, version, events as unknown as Record<string, string>[])).toBe(expected);
  });

  it('honours enumerated versions with ecosystem equality', () => {
    expect(isAffected('pypi', '1.0.0', { intervals: [], versions: ['1.0'] })).toBe(true);
    expect(isAffected('npm', '1.0.0', { intervals: [], versions: ['1.0.1'] })).toBe(false);
  });

  it('projects a record onto the queried package only', () => {
    const template = osvToAdvisory(LODASH, 'npm', 'lodash.template', provenance)!;
    expect(isAffected('npm', '4.5.0', template)).toBe(true);
    expect(fixesAfter('npm', '4.5.0', template)).toEqual([]);
    expect(osvToAdvisory(LODASH, 'npm', 'underscore', provenance)).toBeNull();
    expect(
      osvToAdvisory({ ...LODASH, withdrawn: '2024-01-01' }, 'npm', 'lodash', provenance),
    ).toBeNull();
  });

  it.each([
    ['>= 4.0.0, < 4.17.21', '4.17.20', true],
    ['>=4.0.0 <4.17.21', '3.9.9', false],
    ['<1.0.0 || >=2.0.0 <2.1.0', '2.0.5', true],
    ['<1.0.0 || >=2.0.0 <2.1.0', '1.5.0', false],
    ['= 3.3.6', '3.3.6', true],
    ['*', '1.0.0', true],
  ])('range %s contains %s: %s', (range, version, expected) => {
    expect(
      isAffected('npm', version, { intervals: parseComparatorRange(range)!, versions: [] }),
    ).toBe(expected);
  });

  it('refuses ranges it does not understand', () => {
    expect(parseComparatorRange('^1.0.0 ~ weird ,,')).toBeNull();
  });
});

describe('severity', () => {
  it.each([
    ['CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H', 7.2, 'high'],
    ['CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10, 'critical'],
    ['CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', 9.3, 'critical'],
    ['AV:N/AC:L/Au:N/C:P/I:P/A:P', 7.5, 'high'],
  ])('%s scores %d', (vector, score, severity) => {
    expect(scoreVector(vector)?.score).toBe(score);
    expect(severityFromScore(score)).toBe(severity);
  });

  it.each(['', 'CVSS:3.1/AV:N', 'CVSS:3.1/garbage', 'CVSS:9.9/AV:N'])('rejects %j', (vector) => {
    expect(scoreVector(vector)).toBeNull();
  });
});

describe('sources', () => {
  it('OSV API: batches, follows page tokens and fetches details once', async () => {
    let page = 0;
    const { http, calls } = fakeHttp({
      'https://api.osv.dev/v1/querybatch': () =>
        page++ === 0
          ? { results: [{ vulns: [{ id: LODASH.id, modified: '' }], next_page_token: 't' }, {}] }
          : { results: [{ vulns: [{ id: 'GHSA-other', modified: '' }] }] },
      [`https://api.osv.dev/v1/vulns/${LODASH.id}`]: LODASH,
      'https://api.osv.dev/v1/vulns/GHSA-other': { ...LODASH, id: 'GHSA-other', aliases: [] },
    });
    const result = await new OsvApiSource(http).query([
      npm('lodash', '4.17.20'),
      npm('safe', '1.0.0'),
    ]);
    expect(result.advisories.get('npm:lodash@4.17.20')?.map((a) => a.id)).toEqual([
      LODASH.id,
      'GHSA-other',
    ]);
    expect(result.advisories.get('npm:safe@1.0.0')).toEqual([]);
    expect(JSON.parse(calls[1]!.body!)).toEqual({
      queries: [
        { package: { ecosystem: 'npm', name: 'lodash' }, version: '4.17.20', page_token: 't' },
      ],
    });
  });

  it('npm audit', async () => {
    const { http } = fakeHttp({
      'https://registry.npmjs.org/-/npm/v1/security/advisories/bulk': {
        lodash: [
          {
            id: 1,
            url: `https://github.com/advisories/${LODASH.id}`,
            title: 'Command Injection',
            severity: 'moderate',
            vulnerable_versions: '<4.17.21',
            cwe: ['CWE-94'],
            cvss: { score: 7.2, vectorString: 'CVSS:3.1/AV:N' },
          },
        ],
      },
    });
    const { advisories } = await new NpmAuditSource(http).query([npm('lodash', '4.17.20')]);
    expect(advisories.get('npm:lodash@4.17.20')).toMatchObject([
      { id: LODASH.id, severity: 'medium', cvss: { score: 7.2, version: '3.1' } },
    ]);
  });

  it('PyPI', async () => {
    const { http } = fakeHttp({
      'https://pypi.org/pypi/requests/2.19.0/json': {
        vulnerabilities: [
          {
            id: 'PYSEC-2018-28',
            aliases: ['CVE-2018-18074'],
            details: 'Leaks credentials.\nMore.',
            fixed_in: ['2.20.0'],
            link: 'https://osv.dev/x',
          },
          { id: 'PYSEC-0', withdrawn: '2020-01-01' },
        ],
      },
    });
    const { vulnerabilities } = await collectAdvisories(
      [{ ecosystem: 'pypi', name: 'requests', version: '2.19.0' }],
      [new PyPiAdvisorySource(http)],
    );
    expect(vulnerabilities).toMatchObject([
      {
        id: 'CVE-2018-18074',
        aliases: ['PYSEC-2018-28'],
        summary: 'Leaks credentials.',
        recommendedVersion: '2.20.0',
      },
    ]);
  });

  it('NuGet', async () => {
    const entry = (versions: string) => ({
      url: 'https://github.com/advisories/GHSA-mv2r-q4g5-j8q5',
      severity: 2,
      versions,
    });
    const { http } = fakeHttp({
      'https://api.nuget.org/v3/vulnerabilities/index.json': [
        { '@id': 'https://api.nuget.org/base' },
        { '@id': 'https://api.nuget.org/update' },
      ],
      'https://api.nuget.org/base': { 'acme.lib': [entry('(, 1.5.0)')] },
      'https://api.nuget.org/update': { 'acme.lib': [entry('[2.0.0, 2.1.0)')] },
    });
    const refs = ['1.0.0', '1.5.0', '2.0.1'].map((version) => ({
      ecosystem: 'nuget',
      name: 'Acme.Lib',
      version,
    }));
    const { vulnerabilities } = await collectAdvisories(refs, [new NuGetVulnerabilitySource(http)]);
    expect(vulnerabilities.map((v) => [v.dependency, v.severity, v.recommendedVersion])).toEqual([
      ['nuget:acme.lib@1.0.0', 'high', '1.5.0'],
      ['nuget:acme.lib@2.0.1', 'high', '2.1.0'],
    ]);
  });

  it('GitHub: splits full pages and keeps inclusive ranges with a separate fix', async () => {
    const advisory = {
      ghsa_id: 'GHSA-aaaa-bbbb-cccc',
      cve_id: 'CVE-1',
      summary: 's',
      type: 'reviewed',
      severity: 'critical',
      html_url: 'u',
      vulnerabilities: [
        {
          package: { ecosystem: 'npm', name: 'a' },
          vulnerable_version_range: '<= 1.0.0',
          first_patched_version: '1.0.1',
        },
      ],
    };
    const { http, calls } = fakeHttp({
      'https://api.github.com/advisories?*': (url: string) => {
        const query = new URL(url).searchParams;
        if (query.get('type') === 'malware') return [];
        return query.get('affects')!.includes(',') ? Array(100).fill(advisory) : [advisory];
      },
    });
    const { vulnerabilities } = await collectAdvisories(
      [npm('a', '1.0.0'), npm('b', '1.0.0')],
      [new GitHubAdvisorySource(http)],
    );
    expect(vulnerabilities).toMatchObject([
      {
        id: 'GHSA-aaaa-bbbb-cccc',
        dependency: 'npm:a@1.0.0',
        affectedRanges: ['<= 1.0.0'],
        fixedVersions: ['1.0.1'],
      },
    ]);
    expect(calls).toHaveLength(4);
  });

  it('reports failures per package instead of throwing', async () => {
    const { http } = fakeHttp({
      'https://api.osv.dev/v1/querybatch': new Response('', { status: 500 }),
    });
    const { failures, checked, vulnerabilities } = await collectAdvisories(
      [npm('a', '1.0.0')],
      [new OsvApiSource(http)],
    );
    expect(failures).toMatchObject([{ source: 'osv', packages: ['npm:a@1.0.0'] }]);
    expect(checked.size).toBe(0);
    expect(vulnerabilities).toEqual([]);
  });
});

describe('merging', () => {
  const advisory = (partial: Partial<Advisory>): Advisory => ({
    id: 'X',
    aliases: [],
    summary: 's',
    severity: 'unknown',
    cwes: [],
    malicious: false,
    references: [],
    intervals: parseComparatorRange('<2.0.0')!,
    versions: [],
    provenance,
    ...partial,
  });
  const source = (name: string, ...advisories: Advisory[]): AdvisorySource => ({
    source: name,
    supports: () => true,
    query: async (refs) => ({
      advisories: new Map(refs.map((r) => [`npm:${r.name}@${r.version}`, advisories])),
      failures: [],
    }),
  });

  it('joins advisories connected through a chain of aliases', async () => {
    const { vulnerabilities } = await collectAdvisories(
      [npm('a', '1.0.0')],
      [
        source('one', advisory({ id: 'PYSEC-1', aliases: ['CVE-1'] }), advisory({ id: 'OTHER-1' })),
        source(
          'two',
          advisory({ id: 'GHSA-1', aliases: ['CVE-1'], severity: 'high', summary: 'good summary' }),
        ),
      ],
    );
    expect(vulnerabilities).toHaveLength(2);
    expect(vulnerabilities[0]).toMatchObject({
      id: 'GHSA-1',
      aliases: ['CVE-1', 'PYSEC-1'],
      severity: 'high',
      summary: 'good summary',
    });
    expect(vulnerabilities[0]!.sources).toHaveLength(2);
  });

  it('drops candidates that do not affect the installed version', async () => {
    const { vulnerabilities, checked } = await collectAdvisories(
      [npm('a', '2.0.0')],
      [source('one', advisory({}))],
    );
    expect(vulnerabilities).toEqual([]);
    expect(checked).toEqual(new Set(['npm:a@2.0.0']));
  });

  it('does not recommend a fix that another source calls affected', async () => {
    const { vulnerabilities } = await collectAdvisories(
      [npm('a', '1.0.0')],
      [
        source('one', advisory({ id: 'A', intervals: parseComparatorRange('<1.5.0')! })),
        source(
          'two',
          advisory({ id: 'B', aliases: ['A'], intervals: parseComparatorRange('<1.6.0')! }),
        ),
      ],
    );
    expect(vulnerabilities[0]).toMatchObject({
      fixedVersions: ['1.6.0'],
      recommendedVersion: '1.6.0',
    });
  });

  it('separates maintenance notices from vulnerabilities', async () => {
    const { vulnerabilities, notices } = await collectAdvisories(
      [npm('a', '1.0.0')],
      [
        source(
          'one',
          advisory({ id: 'RUSTSEC-1', informational: 'unmaintained' }),
          advisory({ id: 'RUSTSEC-2', informational: 'unsound' }),
        ),
      ],
    );
    expect(notices.map((n) => n.kind)).toEqual(['unmaintained', 'unsound']);
    expect(vulnerabilities.map((v) => v.id)).toEqual(['RUSTSEC-2']);
  });

  it('ranks malware first', async () => {
    const { vulnerabilities } = await collectAdvisories(
      [npm('a', '1.0.0')],
      [
        source(
          'one',
          advisory({ id: 'GHSA-1', severity: 'critical' }),
          advisory({ id: 'MAL-1', malicious: true, severity: 'critical' }),
        ),
      ],
    );
    expect(vulnerabilities.map((v) => v.id)).toEqual(['MAL-1', 'GHSA-1']);
  });
});

/** Minimal archive with stored (uncompressed) entries. */
function zip(files: Record<string, string>): Buffer {
  const parts: Buffer[] = [];
  const directory: Buffer[] = [];
  let offset = 0;
  for (const [name, content] of Object.entries(files)) {
    const data = Buffer.from(content);
    const header = Buffer.alloc(26);
    header.writeUInt16LE(20, 0);
    header.writeUInt32LE(crc32(data), 10);
    header.writeUInt32LE(data.length, 14);
    header.writeUInt32LE(data.length, 18);
    header.writeUInt16LE(name.length, 22);
    const local = Buffer.concat([Buffer.from('PK\x03\x04'), header, Buffer.from(name), data]);
    const tail = Buffer.alloc(14);
    tail.writeUInt32LE(offset, 10);
    directory.push(
      Buffer.concat([
        Buffer.from('PK\x01\x02'),
        Buffer.from([20, 0]),
        header,
        tail,
        Buffer.from(name),
      ]),
    );
    parts.push(local);
    offset += local.length;
  }
  const central = Buffer.concat(directory);
  const end = Buffer.alloc(18);
  end.writeUInt16LE(directory.length, 4);
  end.writeUInt16LE(directory.length, 6);
  end.writeUInt32LE(central.length, 8);
  end.writeUInt32LE(offset, 12);
  return Buffer.concat([...parts, central, Buffer.from('PK\x05\x06'), end]);
}

describe('offline database', () => {
  let directory: string;
  beforeEach(async () => {
    directory = await mkdtemp(path.join(tmpdir(), 'depcheck-db-'));
  });
  afterEach(() => rm(directory, { recursive: true, force: true }));

  async function database(): Promise<OfflineDatabase> {
    const archive = path.join(directory, 'all.zip');
    await writeFile(
      archive,
      zip({
        'a.json': JSON.stringify(LODASH),
        'b.json': JSON.stringify({ ...LODASH, id: 'GHSA-withdrawn', withdrawn: '2024-01-01' }),
        'README.txt': 'ignored',
      }),
    );
    const db = new OfflineDatabase(path.join(directory, 'db'));
    expect(await db.import('npm', archive)).toMatchObject({ records: 1 });
    return db;
  }

  it('imports an export and answers without a network', async () => {
    const db = await database();
    const { http, calls } = fakeHttp({}, { offline: true });
    const { vulnerabilities } = await collectAdvisories(
      [npm('lodash', '4.17.20'), npm('constructor', '1.0.0')],
      [new OsvAutoSource(http, db)],
    );
    expect(vulnerabilities).toMatchObject([
      {
        id: LODASH.id,
        severity: 'high',
        recommendedVersion: '4.17.21',
        sources: [{ source: 'osv-offline' }],
      },
    ]);
    expect(calls).toEqual([]);
  });

  it('falls back from a failing API to an outdated copy, and says when there is none', async () => {
    const db = await database();
    const info = path.join(directory, 'db', 'npm', 'info.json');
    await writeFile(
      info,
      JSON.stringify({
        ecosystem: 'npm',
        format: 1,
        updatedAt: '2020-01-01T00:00:00Z',
        records: 1,
      }),
    );
    const { http, calls } = fakeHttp({
      'https://api.osv.dev/v1/querybatch': new Response('', { status: 503 }),
    });
    const result = await new OsvAutoSource(http, db).query([
      npm('lodash', '4.17.20'),
      { ecosystem: 'cargo', name: 'x', version: '1.0.0' },
    ]);
    expect(calls).toHaveLength(1);
    expect(result.advisories.get('npm:lodash@4.17.20')).toHaveLength(1);
    expect(result.failures.map((f) => f.packages)).toEqual([['cargo:x@1.0.0']]);
  });
});

describe('NVD', () => {
  it('fills in a missing score without touching the match', async () => {
    const vulnerability = {
      id: 'PYSEC-1',
      aliases: ['CVE-2020-1'],
      severity: 'unknown',
      cwes: [],
      malicious: false,
      sources: [provenance],
    } as unknown as Vulnerability;
    const { http } = fakeHttp({
      'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2020-1': {
        vulnerabilities: [
          {
            cve: {
              metrics: {
                cvssMetricV31: [
                  {
                    cvssData: {
                      baseScore: 9.8,
                      vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                      version: '3.1',
                    },
                  },
                ],
              },
              weaknesses: [{ description: [{ value: 'CWE-79' }, { value: 'NVD-CWE-noinfo' }] }],
            },
          },
        ],
      },
    });
    const { vulnerabilities, errors } = await new NvdEnricher(http).enrich([vulnerability]);
    expect(vulnerabilities[0]).toMatchObject({
      severity: 'critical',
      cvss: { score: 9.8 },
      cwes: ['CWE-79'],
    });
    expect(vulnerabilities[0]!.sources).toHaveLength(2);
    expect(errors).toEqual([]);
  });
});

describe('end of life', () => {
  const cycles = [
    { cycle: '5.2', eol: '2028-04-30', latest: '5.2.3' },
    { cycle: '4.2', eol: '2026-04-30', latest: '4.2.20' },
    { cycle: '3', eol: true },
    { cycle: '6', eol: false },
  ];
  it('matches the most specific release line', () => {
    expect(findCycle('4.2.7', cycles)?.cycle).toBe('4.2');
    expect(findCycle('3.9.1', cycles)?.cycle).toBe('3');
    expect(findCycle('4.1.0', cycles)).toBeNull();
  });
  it('distinguishes ended, ending and open-ended support', async () => {
    const { http } = fakeHttp({ 'https://endoflife.date/api/django.json': cycles });
    const source = new EndOfLifeSource(http);
    const at = (version: string) =>
      source.lookup({ ecosystem: 'pypi', name: 'Django', version }, new Date('2026-05-01'));
    expect(await at('4.2.1')).toMatchObject({
      ended: true,
      endsAt: '2026-04-30',
      latestInCycle: '4.2.20',
    });
    expect(await at('5.2.0')).toMatchObject({ ended: false });
    expect(await at('3.2.0')).toMatchObject({ ended: true, endsAt: null });
    expect(await at('6.0.0')).toBeNull();
    expect(await source.lookup({ ecosystem: 'pypi', name: 'flask', version: '1' })).toBeNull();
  });
});
