import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { type Config, parseConfig, ScanReportSchema, type UserConfig } from '@depcheck/core';
import {
  createContext,
  findConfigFile,
  loadConfig,
  loadConfigFile,
  type ProgressEvent,
  scan,
  scanPath,
} from '@depcheck/engine';
import { type CacheStore, MemoryCache } from '@depcheck/ingestion';
import { MemoryFiles } from '@depcheck/scanner';
import { describe, expect, it } from 'vitest';

const now = new Date('2026-06-01T00:00:00Z');
const directory = () => mkdtempSync(path.join(tmpdir(), 'depcheck-'));

type Release = {
  published: string;
  dependencies?: Record<string, string>;
  deprecated?: string;
  license?: string;
};
const packument = (name: string, versions: Record<string, Release>, latest: string) => ({
  name,
  'dist-tags': { latest },
  license: 'MIT',
  maintainers: [{ name: 'ann' }, { name: 'bob' }],
  repository: { type: 'git', url: `git+https://github.com/acme/${name}.git` },
  versions: Object.fromEntries(
    Object.entries(versions).map(([version, r]) => [
      version,
      {
        name,
        version,
        license: r.license ?? 'MIT',
        dependencies: r.dependencies ?? {},
        ...(r.deprecated ? { deprecated: r.deprecated } : {}),
      },
    ]),
  ),
  time: Object.fromEntries(Object.entries(versions).map(([v, r]) => [v, r.published])),
});

const routes: Record<string, unknown> = {
  'https://registry.npmjs.org/web': packument(
    'web',
    {
      '1.0.0': { published: '2024-01-01T00:00:00Z', dependencies: { parser: '1.0.0' } },
      '1.1.0': { published: '2026-05-01T00:00:00Z', dependencies: { parser: '^1.0.1' } },
    },
    '1.1.0',
  ),
  'https://registry.npmjs.org/parser': packument(
    'parser',
    {
      '1.0.0': { published: '2023-01-01T00:00:00Z' },
      '1.0.1': { published: '2026-04-01T00:00:00Z' },
    },
    '1.0.1',
  ),
  'https://registry.npmjs.org/copyleft': packument(
    'copyleft',
    { '2.0.0': { published: '2026-01-01T00:00:00Z', license: 'GPL-3.0-only' } },
    '2.0.0',
  ),
};
const advisory = {
  id: 'GHSA-aaaa-bbbb-cccc',
  aliases: ['CVE-2026-1'],
  summary: 'Parser accepts anything',
  modified: '2026-04-02T00:00:00Z',
  database_specific: { severity: 'HIGH' },
  affected: [
    {
      package: { ecosystem: 'npm', name: 'parser' },
      ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.0.1' }] }],
    },
  ],
};

/** Serves the synthetic registry and records what was asked. */
function world(overrides: Record<string, () => Response> = {}) {
  const calls: string[] = [];
  const fetch = async (url: string, init: { body?: string; headers: Record<string, string> }) => {
    calls.push(`${url} ${init.headers.accept ?? ''} ${init.body ?? ''}`.trim());
    const override = Object.entries(overrides).find(([prefix]) => url.startsWith(prefix));
    if (override) return override[1]();
    if (url === 'https://api.osv.dev/v1/querybatch') {
      const { queries } = JSON.parse(init.body!) as {
        queries: { package: { name: string }; version: string }[];
      };
      return Response.json({
        results: queries.map((q) =>
          q.package.name === 'parser' && q.version === '1.0.0'
            ? { vulns: [{ id: advisory.id, modified: advisory.modified }] }
            : {},
        ),
      });
    }
    if (url.startsWith('https://api.osv.dev/v1/vulns/')) return Response.json(advisory);
    const value = routes[url];
    return value ? Response.json(value) : new Response('no', { status: 404 });
  };
  return { calls, fetch };
}

const lockfile = JSON.stringify({
  name: 'shop',
  version: '3.1.0',
  lockfileVersion: 3,
  packages: {
    '': {
      name: 'shop',
      version: '3.1.0',
      dependencies: { web: '1.0.0' },
      devDependencies: { copyleft: '^2.0.0' },
    },
    'node_modules/web': { version: '1.0.0', dependencies: { parser: '1.0.0' } },
    'node_modules/parser': { version: '1.0.0' },
    'node_modules/copyleft': { version: '2.0.0', dev: true },
  },
});
const manifest = JSON.stringify({
  name: 'shop',
  version: '3.1.0',
  dependencies: { web: '1.0.0' },
  devDependencies: { copyleft: '^2.0.0' },
});
const project = new MemoryFiles({
  'package.json': manifest,
  'package-lock.json': lockfile,
  'index.js': "require('web')",
});

const base: UserConfig = {
  sources: { advisories: { ecosystem: false }, repository: 'off', downloads: false },
  http: { retries: 0 },
};
function run(
  files = project,
  options: {
    config?: UserConfig;
    world?: ReturnType<typeof world>;
    cache?: CacheStore;
    onProgress?: (e: ProgressEvent) => void;
  } = {},
) {
  const config: Config = parseConfig(options.config ?? base);
  const { fetch } = options.world ?? world();
  return scan(
    files,
    createContext(config, {
      fetch,
      now,
      cache: options.cache ?? new MemoryCache(),
      environment: { DEPCHECK_CACHE_DIR: directory() },
      ...(options.onProgress ? { onProgress: options.onProgress } : {}),
    }),
  );
}

describe('scan', () => {
  it('turns a lockfile into a complete, valid report', async () => {
    const stages = new Set<string>();
    const report = await run(project, { onProgress: (e) => stages.add(e.stage) });
    ScanReportSchema.parse(JSON.parse(JSON.stringify(report)));
    expect(report.project).toEqual({ name: 'shop', version: '3.1.0' });
    expect(report.summary).toMatchObject({
      dependencies: 3,
      direct: 2,
      transitive: 1,
      vulnerableDependencies: 1,
      licenseIssues: 1,
      vulnerabilities: { high: 1 },
    });
    expect(report.vulnerabilities[0]).toMatchObject({
      id: 'GHSA-aaaa-bbbb-cccc',
      aliases: ['CVE-2026-1'],
      severity: 'high',
      recommendedVersion: '1.0.1',
      paths: [['project:.', 'npm:web@1.0.0', 'npm:parser@1.0.0']],
    });
    expect(report.recommendations[0]).toMatchObject({
      type: 'parent-upgrade',
      dependency: 'npm:web@1.0.0',
      to: '1.1.0',
    });
    expect(report.policy.status).toBe('fail');
    expect(report.attributions.map((a) => a.source)).toContain('OSV');
    expect([...stages]).toEqual(
      expect.arrayContaining(['discover', 'registry', 'advisories', 'analysis', 'recommendations']),
    );
    const parser = report.dependencies.find((d) => d.name === 'parser')!;
    expect(parser).toMatchObject({
      direct: false,
      depth: 2,
      devOnly: false,
      latest: '1.0.1',
      purl: 'pkg:npm/parser@1.0.0',
      maintainers: ['ann', 'bob'],
    });
    for (const m of parser.metrics) expect(m.provenance.source).toBe('npm-registry');
  });

  it('is reproducible apart from id and duration', async () => {
    const strip = ({ id: _i, durationMs: _d, ...rest }: Awaited<ReturnType<typeof run>>) =>
      JSON.parse(JSON.stringify(rest, (k, v) => (k === 'fetchedAt' ? undefined : v)));
    expect(strip(await run())).toEqual(strip(await run()));
  });

  it('does not repeat a request within a scan, nor across scans that share a cache', async () => {
    const cache = new MemoryCache();
    const first = world();
    await run(project, { world: first, cache });
    expect(new Set(first.calls).size).toBe(first.calls.length);
    const second = world();
    await run(project, { world: second, cache });
    expect(second.calls).toEqual([]);
  });

  it('estimates versions when there is no lockfile', async () => {
    const report = await run(new MemoryFiles({ 'package.json': manifest }));
    expect(report.snapshots[0]!.resolution).toBe('resolved');
    expect(report.dependencies.map((d) => d.key).sort()).toEqual([
      'npm:copyleft@2.0.0',
      'npm:parser@1.0.0',
      'npm:web@1.0.0',
    ]);
    expect(report.snapshots[0]!.warnings.map((w) => w.code)).toContain('estimated-resolution');
  });

  it('lists requirements when it may not resolve them', async () => {
    const report = await run(new MemoryFiles({ 'package.json': manifest }), {
      config: { ...base, scan: { resolveWithoutLockfile: false } },
    });
    expect(report.dependencies).toEqual([]);
    expect(report.snapshots[0]!.unresolved.map((u) => u.name)).toEqual(['web', 'copyleft']);
    expect(report.summary.healthScore).toBeNull();
  });

  it('can leave development dependencies out', async () => {
    const report = await run(project, { config: { ...base, scan: { includeDevelopment: false } } });
    expect(report.dependencies.map((d) => d.name).sort()).toEqual(['parser', 'web']);
  });

  it('keeps going when a registry is down, and says what is missing', async () => {
    const report = await run(project, {
      world: world({ 'https://registry.npmjs.org/': () => new Response('', { status: 503 }) }),
    });
    expect(report.vulnerabilities).toHaveLength(1);
    const web = report.dependencies.find((d) => d.name === 'web')!;
    expect(web.gaps).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ field: 'registry', reason: 'unavailable' }),
      ]),
    );
    expect(web.health.confidence).toBeLessThan(0.5);
    expect(report.sources.find((s) => s.source === 'npm-registry')!.status).toBe('failed');
    // An outage must not read as a licence problem.
    expect(report.policy.violations.filter((v) => v.rule === 'licenses')).toEqual([]);
  });

  it('counts every package that a source could not check', async () => {
    const report = await run(
      new MemoryFiles({
        'requirements.txt':
          'alpha==1.0.0\n    # via beta\nbeta==2.0.0\n    # via gamma\ngamma==3.0.0\n    # via -r requirements.in\n',
      }),
      { config: { http: { offline: true } } },
    );
    const pypi = report.sources.find((s) => s.source === 'pypi-advisories')!;
    expect(pypi.detail).toMatch(/\(3 packages not checked\)/);
  });

  it('does not claim that a source was asked when no version is known', async () => {
    const report = await run(new MemoryFiles({ 'requirements.txt': 'alpha>=1' }), {
      config: { http: { offline: true } },
    });
    expect(report.dependencies).toEqual([]);
    expect(report.sources.filter((s) => s.status === 'ok')).toEqual([]);
    expect(report.snapshots[0]!.unresolved[0]!.reason).toMatch(/offline/);
  });

  it('never reports a clean bill of health when advisories could not be checked', async () => {
    const report = await run(project, {
      world: world({ 'https://api.osv.dev/': () => new Response('', { status: 500 }) }),
    });
    expect(report.vulnerabilities).toEqual([]);
    const osv = report.sources.find((s) => s.source === 'osv')!;
    expect(osv.status).toBe('failed');
    expect(osv.detail).toMatch(/3 packages not checked/);
    const security = report.dependencies[0]!.health.categories.find(
      (c) => c.category === 'security',
    )!;
    expect(security.signals.find((s) => s.id === 'known-vulnerabilities')!.score).toBeNull();
  });

  it('works without a network', async () => {
    const w = world();
    const report = await run(project, { world: w, config: { ...base, http: { offline: true } } });
    expect(w.calls).toEqual([]);
    expect(report.summary.dependencies).toBe(3);
    expect(report.sources.find((s) => s.source === 'osv-offline')).toMatchObject({
      status: 'failed',
      detail: expect.stringContaining('depcheck db update'),
    });
  });

  it('merges projects of several ecosystems', async () => {
    const files = new MemoryFiles({
      'package-lock.json': lockfile,
      'tool/Cargo.lock': 'version = 4\n[[package]]\nname = "tool"\nversion = "0.1.0"\n',
    });
    const report = await run(files);
    expect(report.snapshots.map((s) => s.ecosystem).sort()).toEqual(['cargo', 'npm']);
  });

  it('explains when there is nothing to scan', async () => {
    await expect(run(new MemoryFiles({ 'readme.md': '' }))).rejects.toMatchObject({
      code: 'NO_MANIFESTS',
    });
    await expect(run(new MemoryFiles({ 'package-lock.json': '{' }))).rejects.toThrow(
      /package-lock\.json/,
    );
  });
});

describe('configuration files', () => {
  it('loads TypeScript that imports defineConfig, without an install', async () => {
    const dir = directory();
    writeFileSync(
      path.join(dir, 'depcheck.config.ts'),
      "import { defineConfig } from '@depcheck/core';\nconst days: number = 90;\nexport default defineConfig({ rules: { staleRelease: { level: 'error', maxAgeDays: days } } });",
    );
    const { config, file } = await loadConfig(dir);
    expect(file).toBe(path.join(dir, 'depcheck.config.ts'));
    expect(config.rules.staleRelease).toEqual({ level: 'error', maxAgeDays: 90, directOnly: true });
  });

  it('accepts JSON, falls back to defaults and explains mistakes', async () => {
    const dir = directory();
    expect((await loadConfig(dir)).file).toBeNull();
    expect(findConfigFile(dir)).toBeNull();
    const file = path.join(dir, 'depcheck.config.json');
    writeFileSync(file, '{"rules":{"vulnerabilites":{}}}');
    await expect(loadConfigFile(file)).rejects.toThrow(
      /depcheck\.config\.json[\s\S]*vulnerabilites/,
    );
    writeFileSync(file, '{');
    await expect(loadConfigFile(file)).rejects.toMatchObject({ code: 'CONFIG_INVALID' });
    await expect(loadConfig(dir, 'missing.ts')).rejects.toThrow(/does not exist/);
  });
});

describe('scanPath', () => {
  it('narrows the scan to the given manifest', async () => {
    const dir = directory();
    writeFileSync(path.join(dir, 'package.json'), manifest);
    writeFileSync(path.join(dir, 'package-lock.json'), lockfile);
    writeFileSync(path.join(dir, 'Cargo.lock'), 'version = 4\n');
    const options = {
      fetch: world().fetch,
      now,
      cache: new MemoryCache(),
      config: parseConfig(base),
      environment: { DEPCHECK_CACHE_DIR: dir },
    };
    const report = await scanPath(path.join(dir, 'package.json'), options);
    expect(report.snapshots.map((s) => s.ecosystem)).toEqual(['npm']);
    expect(report.snapshots[0]!.resolution).toBe('lockfile');
    writeFileSync(path.join(dir, 'x.txt'), '');
    await expect(scanPath(path.join(dir, 'x.txt'), options)).rejects.toMatchObject({
      code: 'UNSUPPORTED_FORMAT',
    });
    await expect(scanPath(path.join(dir, 'nope'), options)).rejects.toMatchObject({
      code: 'INVALID_INPUT',
    });
  });
});
