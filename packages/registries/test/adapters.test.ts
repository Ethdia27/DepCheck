import {
  CargoRegistry,
  createRegistries,
  evaluateMarker,
  GitHubCollector,
  GitLabCollector,
  indexPath,
  MavenRegistry,
  NpmRegistry,
  NuGetRegistry,
  normalizeRepositoryUrl,
  PyPiRegistry,
  parseListing,
  RepositoryCollectors,
} from '@depcheck/registries';
import { describe, expect, it } from 'vitest';
import { fakeHttp } from '../../../test/support.js';

describe('npm', () => {
  const packument = {
    'dist-tags': { latest: '2.0.0' },
    license: { type: 'MIT' },
    repository: { url: 'git+ssh://git@github.com/acme/widget.git' },
    maintainers: [{ name: 'ann' }, { name: 'bob' }],
    time: { '1.0.0': '2020-01-01T00:00:00Z', '2.0.0': '2024-01-01T00:00:00Z' },
    versions: {
      '1.0.0': {
        license: 'MIT',
        _npmUser: { name: 'ann' },
        dependencies: { a: '1' },
        deprecated: 'use 2.x',
      },
      '2.0.0': {
        license: 'MIT',
        deprecated: '',
        scripts: { postinstall: 'node x.js' },
        _npmUser: { name: 'GitHub Actions', trustedPublisher: { id: 'github' } },
      },
    },
  };

  it('normalises a packument', async () => {
    const { http } = fakeHttp({ 'https://registry.npmjs.org/@acme%2fwidget': packument });
    const profile = await new NpmRegistry(http).fetchProfile('@acme/widget');
    expect(profile.latest?.value).toBe('2.0.0');
    expect(profile.license?.value).toBe('MIT');
    expect(profile.repository?.value).toBe('https://github.com/acme/widget');
    expect(profile.maintainers?.value).toEqual(['ann', 'bob']);
    expect(profile.deprecated).toBeUndefined();
    expect(profile.versions?.value).toEqual([
      {
        version: '1.0.0',
        publishedAt: '2020-01-01T00:00:00.000Z',
        deprecated: 'use 2.x',
        license: 'MIT',
        hasInstallScript: false,
        publisher: 'ann',
        hasAttestation: false,
        dependencyCount: 1,
      },
      {
        version: '2.0.0',
        publishedAt: '2024-01-01T00:00:00.000Z',
        license: 'MIT',
        hasInstallScript: true,
        hasAttestation: true,
        dependencyCount: 0,
      },
    ]);
    expect(profile.versions?.provenance).toMatchObject({ source: 'npm-registry', cached: false });
  });

  it('computes a download trend from two equal periods', async () => {
    const daily = [...Array(28).fill({ downloads: 10 }), ...Array(28).fill({ downloads: 5 })];
    const { http } = fakeHttp({ 'https://api.npmjs.org/downloads/range/*': { downloads: daily } });
    const stats = await new NpmRegistry(http).fetchDownloads('x');
    expect(stats.value).toEqual({ recent: 140, periodDays: 28, trend: -0.5 });
  });

  it('asks about many packages at once where npm allows it', async () => {
    const daily = (n: number) => ({ downloads: Array(56).fill({ downloads: n }) });
    const { http, calls } = fakeHttp({
      'https://api.npmjs.org/downloads/range/*': (url: string) =>
        url.endsWith('/a,b,gone') ? { a: daily(1), b: daily(2), gone: null } : daily(3),
    });
    const npm = new NpmRegistry(http);
    npm.planDownloads(['b', '@s/c', 'a', 'gone']);
    const [a, b, c, gone] = await Promise.allSettled(
      ['a', 'b', '@s/c', 'gone'].map((n) => npm.fetchDownloads(n)),
    );
    expect(a).toMatchObject({ value: { value: { recent: 28 } } });
    expect(b).toMatchObject({ value: { value: { recent: 56 } } });
    expect(c).toMatchObject({ value: { value: { recent: 84 } } });
    expect(gone).toMatchObject({ reason: { code: 'NOT_FOUND' } });
    expect(calls).toHaveLength(2);
    // One package alone is answered without the outer object.
    npm.planDownloads(['a']);
    expect((await npm.fetchDownloads('a')).value.recent).toBe(84);
  });

  it('sends registry tokens only to the configured registry', async () => {
    const { http, calls } = fakeHttp({
      'https://npm.acme.test/x': packument,
      'https://api.npmjs.org/*': { downloads: [] },
    });
    const registries = createRegistries(
      http,
      {
        npm: { url: 'https://npm.acme.test/', tokenEnv: 'NPM_TOKEN' },
        pypi: {},
        cargo: {},
        maven: {},
        nuget: {},
      },
      { NPM_TOKEN: 'secret' },
    );
    const npm = registries.get('npm')!;
    await npm.fetchProfile('x', { detail: 'full', installed: [] });
    await npm.fetchDownloads!('x');
    expect(calls.map((c) => c.headers.authorization)).toEqual(['Bearer secret', undefined]);
  });
});

describe('PyPI', () => {
  it('normalises metadata and prefers structured licence data', async () => {
    const { http } = fakeHttp({
      'https://pypi.org/pypi/thing/json': {
        info: {
          version: '2.0',
          license: 'x'.repeat(5000),
          classifiers: [
            'License :: OSI Approved :: BSD License',
            'Development Status :: 7 - Inactive',
          ],
          project_urls: {
            Docs: 'https://thing.dev',
            Source: 'https://github.com/a/thing/tree/main',
          },
        },
        releases: {
          '1.0': [
            { upload_time_iso_8601: '2020-01-01T00:00:00Z', yanked: true, yanked_reason: 'broken' },
          ],
          '1.5': [],
          '2.0': [{ upload_time_iso_8601: '2021-01-01T00:00:00Z', yanked: false }],
        },
        ownership: {
          roles: [
            { user: 'ann', role: 'Owner' },
            { user: 'ann', role: 'Maintainer' },
          ],
        },
      },
    });
    const profile = await new PyPiRegistry(http).fetchProfile('thing');
    expect(profile.license?.value).toBe('BSD-3-Clause');
    expect(profile.repository?.value).toBe('https://github.com/a/thing');
    expect(profile.maintainers?.value).toEqual(['ann']);
    expect(profile.deprecated?.value).toMatch(/Inactive/);
    expect(profile.versions?.value).toEqual([
      {
        version: '1.0',
        publishedAt: '2020-01-01T00:00:00.000Z',
        yanked: true,
        deprecated: 'broken',
      },
      { version: '2.0', publishedAt: '2021-01-01T00:00:00.000Z' },
    ]);
  });

  it('drops requirements for extras and other platforms', async () => {
    const { http } = fakeHttp({
      'https://pypi.org/pypi/t/1.0/json': {
        info: {
          requires_dist: [
            'a>=1',
            'b; extra == "x"',
            'c; sys_platform == "win32"',
            'd (<3) ; python_version >= "3.8"',
          ],
        },
      },
    });
    const requirements = await new PyPiRegistry(http).fetchRequirements('t', '1.0');
    expect(requirements.map((r) => `${r.name}${r.range}`)).toEqual(['a>=1', 'd<3']);
  });

  it.each([
    ['python_version < "3.9"', false],
    ['python_version >= "3.9" and (os_name == "nt" or sys_platform != "win32")', true],
    ["platform_system in 'Linux Darwin'", true],
    ['extra == "dev" and python_version > "3"', false],
    ['this is not a marker', true],
  ])('evaluates %s as %s', (marker, expected) => {
    expect(evaluateMarker(marker)).toBe(expected);
  });
});

describe('crates.io', () => {
  const index = [
    { vers: '1.0.0', yanked: true, deps: [] },
    {
      vers: '1.1.0',
      yanked: false,
      deps: [
        { name: 'r', package: 'rand', req: '^0.8', optional: false, kind: 'normal' },
        { name: 't', req: '1', optional: false, kind: 'dev' },
      ],
    },
    { vers: '2.0.0-rc.1', yanked: false, deps: [] },
  ]
    .map((e) => JSON.stringify(e))
    .join('\n');

  it('lays out index paths like Cargo', () => {
    expect(['a', 'ab', 'abc', 'Serde'].map(indexPath)).toEqual([
      '1/a',
      '2/ab',
      '3/a/abc',
      'se/rd/serde',
    ]);
  });

  it('uses only the index for transitive crates and explains the gaps', async () => {
    const { http, calls } = fakeHttp({ 'https://index.crates.io/de/mo/demo': index });
    const registry = new CargoRegistry(http);
    const profile = await registry.fetchProfile('demo', { detail: 'basic' });
    expect(profile.latest?.value).toBe('1.1.0');
    expect(profile.gaps.map((g) => g.reason)).toEqual(Array(4).fill('limit-reached'));
    expect(calls).toHaveLength(1);
    expect(await registry.fetchRequirements('demo', '1.1.0')).toEqual([
      { name: 'rand', range: '^0.8', scope: 'production', optional: false },
    ]);
  });

  it('adds dates, licences and owners for direct crates, tolerating partial failure', async () => {
    const { http } = fakeHttp({
      'https://index.crates.io/de/mo/demo': index,
      'https://crates.io/api/v1/crates/demo': {
        crate: { repository: 'https://github.com/a/demo', recent_downloads: 900 },
        versions: [
          {
            num: '1.1.0',
            created_at: '2024-01-01T00:00:00Z',
            yanked: false,
            license: 'MIT OR Apache-2.0',
            published_by: { login: 'ann' },
          },
        ],
      },
      'https://crates.io/api/v1/crates/demo/owners': new Response('', { status: 500 }),
    });
    const profile = await new CargoRegistry(http).fetchProfile('demo', { detail: 'full' });
    expect(profile.license?.value).toBe('MIT OR Apache-2.0');
    expect(profile.maintainers).toBeUndefined();
    expect(profile.gaps).toMatchObject([{ field: 'maintainers', reason: 'unavailable' }]);
  });
});

describe('Maven Central', () => {
  const base = 'https://repo1.maven.org/maven2/org/acme';
  it('reads dates from the directory listing and licences from parent POMs', async () => {
    const { http } = fakeHttp({
      [`${base}/lib/maven-metadata.xml`]:
        '<metadata><versioning><versions><version>1.0</version><version>1.1</version><version>2.0-rc1</version></versions></versioning></metadata>',
      [`${base}/lib/`]:
        '<a href="1.0/" title="1.0/">1.0/</a>   2020-01-02 03:04   -\n<a href="1.1/" title="1.1/">1.1/</a>  2021-01-02 03:04   -',
      [`${base}/lib/1.0/lib-1.0.pom`]:
        '<project><parent><groupId>org.acme</groupId><artifactId>parent</artifactId><version>7</version></parent><artifactId>lib</artifactId></project>',
      [`${base}/parent/7/parent-7.pom`]:
        '<project><groupId>org.acme</groupId><artifactId>parent</artifactId><version>7</version><licenses><license><name>Apache License, Version 2.0</name></license><license><name>MIT</name></license></licenses><scm><url>https://github.com/acme/lib</url></scm></project>',
    });
    const profile = await new MavenRegistry(http).fetchProfile('org.acme:lib', {
      detail: 'full',
      installed: ['1.0'],
    });
    expect(profile.latest?.value).toBe('1.1');
    expect(profile.versions?.value[0]).toMatchObject({
      publishedAt: '2020-01-02T03:04:00.000Z',
      license: 'Apache-2.0 OR MIT',
    });
    expect(profile.repository?.value).toBe('https://github.com/acme/lib');
    expect(profile.gaps).toMatchObject([{ field: 'maintainers', reason: 'not-supported' }]);
  });

  it('returns no dates when the listing format changes', () => {
    expect(parseListing('<html><body>Moved</body></html>')).toEqual({});
  });
});

describe('NuGet', () => {
  it('follows pages and reads deprecation, unlisting and framework groups', async () => {
    const leaf = (catalogEntry: object) => ({ catalogEntry });
    const { http } = fakeHttp({
      'https://api.nuget.org/v3/registration5-gz-semver2/acme.lib/index.json': {
        items: [
          { '@id': 'https://api.nuget.org/page1' },
          {
            '@id': 'inline',
            items: [
              leaf({
                version: '2.0.0+build',
                published: '2024-01-01T00:00:00Z',
                listed: true,
                licenseExpression: 'MIT',
                deprecation: { reasons: ['Legacy'], alternatePackage: { id: 'Acme.New' } },
                dependencyGroups: [
                  {
                    targetFramework: '.NETFramework4.6',
                    dependencies: [{ id: 'Old', range: '[1.0, )' }],
                  },
                  { targetFramework: 'net8.0', dependencies: [{ id: 'New', range: '[2.0, )' }] },
                ],
              }),
            ],
          },
        ],
      },
      'https://api.nuget.org/page1': {
        items: [leaf({ version: '1.0.0', published: '1900-01-01T00:00:00Z', listed: false })],
      },
      'https://api.nuget.org/v3-flatcontainer/acme.lib/2.0.0/acme.lib.nuspec':
        '<package><metadata><repository type="git" url="https://github.com/acme/lib.git"/></metadata></package>',
      'https://azuresearch-usnc.nuget.org/*': { data: [{ owners: ['acme'] }] },
    });
    const registry = new NuGetRegistry(http);
    const profile = await registry.fetchProfile('acme.lib', { detail: 'full' });
    expect(profile.versions?.value[0]).toEqual({
      version: '1.0.0',
      yanked: true,
      dependencyCount: 0,
    });
    expect(profile.deprecated?.value).toBe('Deprecated: Legacy Suggested replacement: Acme.New');
    expect(profile.repository?.value).toBe('https://github.com/acme/lib');
    expect(profile.maintainers?.value).toEqual(['acme']);
    expect(await registry.fetchRequirements('acme.lib', '2.0.0')).toEqual([
      { name: 'New', range: '[2.0, )', scope: 'production' },
    ]);
  });
});

describe('registry failures', () => {
  it.each([
    [new Response('', { status: 503 }), 'SOURCE_UNAVAILABLE'],
    ['<html>maintenance</html>', 'INVALID_RESPONSE'],
    [new Response('', { status: 429, headers: { 'retry-after': '3600' } }), 'RATE_LIMITED'],
  ])('rejects with a classified error (%#)', async (response, code) => {
    const { http } = fakeHttp({ 'https://registry.npmjs.org/x': response });
    await expect(new NpmRegistry(http).fetchProfile('x')).rejects.toMatchObject({ code });
  });
});

describe('repositories', () => {
  it.each([
    ['git+https://github.com/a/b.git', 'https://github.com/a/b'],
    ['git@github.com:a/b.git', 'https://github.com/a/b'],
    ['github:a/b', 'https://github.com/a/b'],
    ['a/b', 'https://github.com/a/b'],
    ['scm:git:git://github.com/a/b.git', 'https://github.com/a/b'],
    ['https://www.github.com/a/b/issues/1', 'https://github.com/a/b'],
    ['https://gitlab.com/g/sub/p/-/tree/main', 'https://gitlab.com/g/sub/p'],
    ['https://example.com/a/b', null],
    ['https://github.com/sponsors/a', null],
    ['', null],
  ])('%s → %s', (input, expected) => {
    expect(normalizeRepositoryUrl(input)).toBe(expected);
  });

  const now = new Date('2026-06-01T12:00:00Z');
  const start = '2026-03-03T00:00:00Z';

  it('summarises GitHub activity inside the window', async () => {
    const base = 'https://api.github.com/repos/a/b';
    const { http, calls } = fakeHttp({
      [base]: {
        archived: true,
        stargazers_count: 5,
        forks_count: 1,
        open_issues_count: 7,
        pushed_at: '2026-01-01T00:00:00Z',
      },
      [`${base}/commits?since=${start}&per_page=100`]: [
        { author: { login: 'ann' }, commit: { author: { date: '2026-05-01T00:00:00Z' } } },
        { author: null, commit: { author: { email: 'b@x', date: '2026-04-01T00:00:00Z' } } },
      ],
      [`${base}/issues?state=all&since=${start}&per_page=100`]: [
        { created_at: '2026-05-01T00:00:00Z', closed_at: null },
        { created_at: '2020-01-01T00:00:00Z', closed_at: '2026-05-01T00:00:00Z' },
        {
          created_at: '2026-05-01T00:00:00Z',
          closed_at: '2026-05-02T00:00:00Z',
          pull_request: { merged_at: '2026-05-02T00:00:00Z' },
        },
      ],
    });
    const collectors = new RepositoryCollectors([new GitHubCollector(http, 'token')]);
    const { value } = await collectors.collect('https://github.com/a/b', now);
    expect(value).toMatchObject({
      archived: true,
      commits: 2,
      activeContributors: 2,
      issuesOpened: 1,
      issuesClosed: 1,
      pullRequestsOpened: 1,
      pullRequestsMerged: 1,
      openIssues: 7,
      capped: false,
      lastCommitAt: '2026-05-01T00:00:00Z',
    });
    expect(calls.every((c) => c.headers.authorization === 'Bearer token')).toBe(true);
    await expect(collectors.collect('https://bitbucket.org/a/b', now)).rejects.toThrow(
      /No activity collector/,
    );
  });

  it('summarises GitLab activity', async () => {
    const base = 'https://gitlab.com/api/v4/projects/g%2Fp';
    const { http } = fakeHttp({
      [base]: { star_count: 3, forks_count: 2, last_activity_at: '2026-05-30T00:00:00Z' },
      [`${base}/repository/commits?since=${start}&per_page=100`]: [],
      [`${base}/issues?updated_after=${start}&per_page=100`]: [],
      [`${base}/merge_requests?updated_after=${start}&per_page=100`]: [
        { created_at: '2026-05-01T00:00:00Z', merged_at: '2026-05-02T00:00:00Z' },
      ],
    });
    const { value } = await new RepositoryCollectors([new GitLabCollector(http)]).collect(
      'https://gitlab.com/g/p',
      now,
    );
    expect(value).toMatchObject({
      archived: null,
      commits: 0,
      pullRequestsMerged: 1,
      lastCommitAt: '2026-05-30T00:00:00Z',
    });
  });
});
