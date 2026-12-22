import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { type Io, run } from '@depcheck/cli';
import { ScanReportSchema } from '@depcheck/core';
import { loadConfig } from '@depcheck/engine';
import { MemoryCache } from '@depcheck/ingestion';
import { describe, expect, it } from 'vitest';

const packument = (license: string) => ({
  name: 'a',
  'dist-tags': { latest: '1.0.0' },
  maintainers: [{ name: 'x' }],
  time: { '1.0.0': '2026-01-01T00:00:00Z' },
  versions: { '1.0.0': { name: 'a', version: '1.0.0', license } },
});
function setup(license = 'MIT', files: Record<string, string> = {}) {
  const cwd = mkdtempSync(path.join(tmpdir(), 'depcheck-cli-'));
  const all = {
    'package.json': '{"name":"app","dependencies":{"a":"1.0.0"}}',
    'package-lock.json':
      '{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app","dependencies":{"a":"1.0.0"}},"node_modules/a":{"version":"1.0.0"}}}',
    'index.js': "require('a')",
    ...files,
  };
  for (const [name, content] of Object.entries(all)) writeFileSync(path.join(cwd, name), content);
  const out: string[] = [];
  const err: string[] = [];
  const uploads: { url: string; init: RequestInit }[] = [];
  const io: Partial<Io> = {
    cwd,
    color: false,
    interactive: false,
    environment: { DEPCHECK_CACHE_DIR: path.join(cwd, 'cache') },
    stdout: (t) => out.push(t),
    stderr: (t) => err.push(t),
    context: {
      cache: new MemoryCache(),
      now: new Date('2026-06-01T00:00:00Z'),
      fetch: async (url) =>
        url.startsWith('https://registry.npmjs.org/a')
          ? Response.json(packument(license))
          : url.includes('advisories/bulk')
            ? Response.json({})
            : url.includes('querybatch')
              ? Response.json({ results: [{}] })
              : new Response('', { status: 404 }),
    },
    fetch: (async (url: string, init: RequestInit) => {
      uploads.push({ url, init });
      return Response.json({ id: 'scan-1' });
    }) as typeof fetch,
  };
  return {
    cwd,
    uploads,
    io,
    out: () => out.join(''),
    err: () => err.join(''),
    cli: (...args: string[]) => run(args, io),
  };
}

describe('depcheck scan', () => {
  it('scans a single manifest, as in the README', async () => {
    const t = setup();
    expect(await t.cli('scan', './package.json')).toBe(0);
    expect(t.out()).toContain('1 dependency: 1 direct');
    expect(t.out()).toContain('No known advisories');
    expect(t.out()).toContain('Policy passed');
  });

  it('distinguishes failed policies from failed runs', async () => {
    expect(await setup('GPL-3.0-only').cli('scan')).toBe(0);
    expect(await setup('GPL-3.0-only').cli('scan', '--fail-on', 'warn')).toBe(1);
    const strict = {
      'depcheck.config.ts':
        "import { defineConfig } from '@depcheck/core';\nexport default defineConfig({ rules: { licenses: { level: 'error' } } });",
    };
    expect(await setup('GPL-3.0-only', strict).cli('scan')).toBe(1);
    expect(await setup('GPL-3.0-only', strict).cli('scan', '--fail-on', 'never')).toBe(0);
    const missing = setup();
    expect(await missing.cli('scan', 'nowhere')).toBe(2);
    expect(missing.err()).toContain('nowhere does not exist');
    expect(await setup('MIT', { 'depcheck.config.json': '{"nope":1}' }).cli('scan')).toBe(2);
    expect(await setup().cli('scan', '--format', 'pdf')).toBe(2);
  });

  it('prints machine-readable output cleanly and writes several files', async () => {
    const t = setup();
    expect(
      await t.cli('scan', '-f', 'json', '-o', 'out/report.html', '-o', 'out/report.sarif'),
    ).toBe(0);
    expect(ScanReportSchema.parse(JSON.parse(t.out())).project.name).toBe('app');
    expect(readFileSync(path.join(t.cwd, 'out/report.html'), 'utf8')).toMatch(/^<!doctype html>/);
    expect(existsSync(path.join(t.cwd, 'out/report.sarif'))).toBe(true);
    expect(await setup().cli('scan', '-o', 'report.xyz')).toBe(2);
  });

  it('compares with a baseline', async () => {
    const t = setup();
    await t.cli('scan', '-o', 'base.json', '-q');
    expect(t.out()).toBe('');
    await t.cli('scan', '-f', 'markdown', '--baseline', 'base.json');
    expect(t.out()).toContain('No dependency changes');
    expect(await t.cli('scan', '--baseline', 'package.json')).toBe(2);
  });

  it('uploads to a server without leaking the token', async () => {
    const t = setup();
    expect(await t.cli('scan', '--push', 'https://dep.example')).toBe(2);
    expect(t.err()).toContain('DEPCHECK_TOKEN');
    t.io.environment!.DEPCHECK_TOKEN = 'dck_secret';
    expect(await t.cli('scan', '--push', 'https://dep.example/', '--branch', 'main')).toBe(0);
    expect(t.uploads[0]!.url).toBe('https://dep.example/api/v1/reports');
    expect(new Headers(t.uploads[0]!.init.headers).get('authorization')).toBe('Bearer dck_secret');
    expect(JSON.parse(t.uploads[0]!.init.body as string)).toMatchObject({
      project: 'app',
      branch: 'main',
    });
    expect(t.out() + t.err()).not.toContain('dck_secret');
  });
});

describe('other commands', () => {
  it('explains a score with its evidence', async () => {
    const t = setup();
    expect(await t.cli('explain', 'a')).toBe(0);
    expect(t.out()).toMatch(/maintenance \d+/);
    expect(t.out()).toContain('[npm-registry,');
    expect(await t.cli('explain', 'nope')).toBe(2);
  });

  it('writes a valid configuration, but never over an existing one', async () => {
    const t = setup();
    expect(await t.cli('init')).toBe(0);
    expect((await loadConfig(t.cwd)).config.rules.vulnerabilities.minSeverity).toBe('high');
    expect(await t.cli('init')).toBe(2);
    expect(t.err()).toContain('exists already');
  });

  it('shows the state of the offline database', async () => {
    const t = setup();
    expect(await t.cli('db', 'status')).toBe(0);
    expect(t.out()).toMatch(/npm\s+not downloaded/);
    expect(await t.cli('db', 'update', 'fortran')).toBe(2);
  });

  it('has help and a version', async () => {
    const t = setup();
    expect(await t.cli('--version')).toBe(0);
    expect(await t.cli('--help')).toBe(0);
    expect(t.out()).toContain('scan');
    expect(await t.cli('frobnicate')).toBe(2);
  });
});
