import { parseConfig, ScanReportSchema } from '@depcheck/core';
import { createContext, scan } from '@depcheck/engine';
import { MemoryCache } from '@depcheck/ingestion';
import { render } from '@depcheck/reporters';
import { MemoryFiles } from '@depcheck/scanner';
import { expect, it } from 'vitest';

const PACKAGES = 10_000;
const PROJECTS = 50;
const now = new Date('2026-06-01T00:00:00Z');

/** An npm monorepo with 50 workspaces and 10,000 packages. */
function monorepo(): Record<string, string> {
  let seed = 7;
  const random = (n: number) => {
    seed = (seed * 48271) % 2147483647;
    return seed % n;
  };
  const files: Record<string, string> = {};
  const packages: Record<string, unknown> = {
    '': { name: 'large', workspaces: ['apps/*'] },
  };
  files['package.json'] = JSON.stringify({ name: 'large', workspaces: ['apps/*'] });
  for (let p = 0; p < PROJECTS; p++) {
    const dependencies = Object.fromEntries(
      Array.from({ length: 20 }, (_, i) => [`p${p * 20 + i}`, '^1.0.0']),
    );
    const manifest = { name: `app-${p}`, version: '1.0.0', dependencies };
    packages[`apps/app-${p}`] = manifest;
    packages[`node_modules/app-${p}`] = { resolved: `apps/app-${p}`, link: true };
    files[`apps/app-${p}/package.json`] = JSON.stringify(manifest);
  }
  const children = Array.from({ length: PACKAGES }, () => new Set<number>());
  for (let i = PROJECTS * 20; i < PACKAGES; i++) children[random(i)]!.add(i);
  for (let i = 0; i < PACKAGES; i++) {
    for (let k = 0; k < 3; k++) {
      const to = i + 1 + random(500);
      if (to < PACKAGES) children[i]!.add(to);
    }
    packages[`node_modules/p${i}`] = {
      version: '1.0.0',
      dependencies: Object.fromEntries([...children[i]!].map((c) => [`p${c}`, '^1.0.0'])),
    };
  }
  files['package-lock.json'] = JSON.stringify({ name: 'large', lockfileVersion: 3, packages });
  return files;
}

/** Answers at once, so that only DepCheck's own work is measured. */
const answer = async (url: string, init: { body?: string }): Promise<Response> => {
  const name = /^https:\/\/registry\.npmjs\.org\/(p\d+)$/.exec(url)?.[1];
  if (name) {
    return Response.json({
      name,
      'dist-tags': { latest: '1.1.0' },
      maintainers: [{ name: 'a' }, { name: 'b' }],
      time: { '1.0.0': '2025-01-01T00:00:00Z', '1.1.0': '2026-01-01T00:00:00Z' },
      versions: {
        '1.0.0': { name, version: '1.0.0', license: 'MIT' },
        '1.1.0': { name, version: '1.1.0', license: 'MIT' },
      },
    });
  }
  if (url.includes('querybatch')) {
    const { queries } = JSON.parse(init.body!) as { queries: { package: { name: string } }[] };
    return Response.json({
      results: queries.map((q) =>
        Number(q.package.name.slice(1)) % 100 === 0
          ? { vulns: [{ id: `GHSA-${q.package.name}`, modified: '2026-01-01T00:00:00Z' }] }
          : {},
      ),
    });
  }
  const id = /vulns\/GHSA-(p\d+)$/.exec(url)?.[1];
  if (id) {
    return Response.json({
      id: `GHSA-${id}`,
      summary: 'Synthetic',
      database_specific: { severity: 'HIGH' },
      affected: [
        {
          package: { ecosystem: 'npm', name: id },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.1.0' }] }],
        },
      ],
    });
  }
  return url.includes('advisories/bulk') ? Response.json({}) : new Response('', { status: 404 });
};

it('scans a monorepo with 10,000 packages within seconds', async () => {
  const files = new MemoryFiles(monorepo());
  const context = createContext(parseConfig({ sources: { downloads: false } }), {
    cache: new MemoryCache(),
    environment: {},
    fetch: answer,
    now,
  });
  const timings: Record<string, number> = {};
  const measure = async <T>(name: string, run: () => T | Promise<T>): Promise<T> => {
    const start = performance.now();
    const result = await run();
    timings[name] = Math.round(performance.now() - start);
    return result;
  };
  const report = await measure('scan', () => scan(files, context));
  await measure('validate', () => ScanReportSchema.parse(report));
  const json = await measure('json', () => render(report, 'json'));
  await measure('markdown', () => render(report, 'markdown'));
  timings['report MB'] = Math.round(json.length / 1e6);
  console.table(timings);

  expect(report.summary.dependencies).toBe(PACKAGES);
  expect(report.snapshots[0]!.importers).toHaveLength(PROJECTS + 1);
  expect(report.summary.vulnerabilities.high).toBe(PACKAGES / 100);
  expect(report.recommendations.length).toBeGreaterThan(0);
  // Several times what a laptop needs, to catch only real regressions.
  expect(timings.scan).toBeLessThan(40_000);
  expect(timings.validate).toBeLessThan(10_000);
});
