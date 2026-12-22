import { createServer, type IncomingMessage } from 'node:http';
import { gzipSync } from 'node:zlib';
import { parseConfig, type ScanReport } from '@depcheck/core';
import { DepCheckClient, verifyWebhook } from '@depcheck/sdk';
import { bootstrap } from '@depcheck/server';
import { eq } from 'drizzle-orm';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { reports, scans } from '../src/schema.js';
import { lockfile, startServer, type TestServer, until } from './harness.js';

let server: TestServer;
let admin: DepCheckClient;
let adminToken: string;
const as = (token: string) => new DepCheckClient({ baseUrl: server.url, token });
const status = (promise: Promise<unknown>) =>
  promise.then(
    () => 200,
    (e: { status: number }) => e.status,
  );

beforeAll(async () => {
  server = await startServer();
  ({ token: adminToken } = await server.organization());
  admin = as(adminToken);
});
afterAll(() => server.stop());

const OLD = { 'package-lock.json': lockfile({ web: '1.0.0', parser: '1.0.0' }) };
const NEW = { 'package-lock.json': lockfile({ web: '1.1.0', parser: '1.1.0' }) };
async function scanned(
  client: DepCheckClient,
  name: string,
  files: Record<string, string> = OLD,
  extra = {},
) {
  const existing = (await client.projects.list({ search: name })).items.find(
    (p) => p.name === name,
  );
  const project = existing ?? (await client.projects.create(name));
  const { id } = await client.projects.scan(project.id, { files, ...extra });
  const scan = await client.scans.wait(id, { intervalMs: 20 });
  return {
    project,
    scan,
    report: scan.status === 'completed' ? await client.scans.report(id) : null,
  };
}

describe('scans', () => {
  it('scans submitted files in the background', async () => {
    const { project, scan, report } = await scanned(admin, 'scans');
    expect(scan).toMatchObject({
      status: 'completed',
      trigger: 'api',
      policyStatus: 'fail',
      summary: { dependencies: 2, vulnerabilities: { high: 1 } },
    });
    expect(report!.project.name).toBe('scans');
    expect(report!.recommendations[0]).toMatchObject({ type: 'parent-upgrade', to: '1.1.0' });
    expect((await admin.projects.get(project.id)).latestScan!.id).toBe(scan.id);
  });

  it('serves reports compressed or plain', async () => {
    const { scan } = await scanned(admin, 'compressed');
    const url = `${server.url}/api/v1/scans/${scan.id}/report`;
    const headers = { authorization: `Bearer ${adminToken}` };
    const gz = await fetch(url, { headers: { ...headers, 'accept-encoding': 'gzip' } });
    expect(gz.headers.get('content-encoding')).toBe('gzip');
    const plain = await fetch(url, { headers: { ...headers, 'accept-encoding': 'identity' } });
    expect(plain.headers.get('content-encoding')).toBeNull();
    expect(await plain.json()).toEqual(await gz.json());
  });

  it('explains failures without internal details', async () => {
    const { scan } = await scanned(admin, 'empty', { 'README.md': 'hi' });
    expect(scan).toMatchObject({
      status: 'failed',
      error: expect.stringContaining('No supported manifest'),
    });
    expect(await status(admin.scans.report(scan.id))).toBe(404);
    const project = await admin.projects.create('traversal');
    expect(
      await status(admin.projects.scan(project.id, { files: { '../../etc/passwd': '' } })),
    ).toBe(400);
    expect(await status(admin.projects.scan(project.id, { files: {} }))).toBe(400);
  });

  it('accepts reports from CI and creates the project once, even in parallel', async () => {
    const { report } = await scanned(admin, 'upload-source');
    const uploaded = await Promise.all(
      [1, 2, 3].map(() =>
        admin.uploadReport({ project: 'from-ci', report: report!, commit: 'abc' }),
      ),
    );
    expect(new Set(uploaded.map((s) => s.projectId)).size).toBe(1);
    expect(uploaded[0]).toMatchObject({ status: 'completed', trigger: 'upload', commit: 'abc' });
    expect(
      await status(
        admin.uploadReport({ project: 'bad', report: { nope: 1 } as unknown as ScanReport }),
      ),
    ).toBe(400);
  });

  it('keeps feature branches out of the current state', async () => {
    const first = await scanned(admin, 'branches', OLD, { branch: 'main' });
    await admin.projects.update(first.project.id, { defaultBranch: 'main' });
    const feature = await scanned(admin, 'branches', NEW, { branch: 'feature' });
    expect(feature.scan.policyStatus).toBe('pass');
    expect((await admin.projects.get(first.project.id)).latestScan!.id).toBe(first.scan.id);
    expect((await admin.projects.trends(first.project.id)).points).toHaveLength(1);
    expect((await admin.projects.scans(first.project.id)).items).toHaveLength(2);
  });

  it('compares two scans and pages through history', async () => {
    const before = await scanned(admin, 'history');
    const after = await scanned(admin, 'history', NEW);
    const diff = await admin.scans.diff(before.scan.id, after.scan.id);
    expect(diff.fixedVulnerabilities.map((v) => v.id)).toEqual(['GHSA-parser']);
    expect(diff.changes.map((c) => c.kind)).toEqual(['upgraded', 'upgraded']);
    const first = await admin.projects.scans(before.project.id, { limit: 1 });
    expect(first.items[0]!.id).toBe(after.scan.id);
    const second = await admin.projects.scans(before.project.id, {
      limit: 1,
      cursor: first.nextCursor!,
    });
    expect(second.items[0]!.id).toBe(before.scan.id);
    expect(second.nextCursor).toBeNull();
    expect(await status(admin.projects.scans(before.project.id, { cursor: 'rubbish' }))).toBe(400);
  });

  it('prunes old report bodies but keeps the trend', async () => {
    const { report, project } = await scanned(admin, 'pruned');
    for (let i = 0; i < 4; i++) await admin.uploadReport({ project: 'pruned', report: report! });
    const kept = await server.db
      .select({ id: reports.scanId })
      .from(reports)
      .innerJoin(scans, eq(scans.id, reports.scanId))
      .where(eq(scans.projectId, project.id));
    expect(kept).toHaveLength(3);
    expect((await admin.projects.trends(project.id)).points).toHaveLength(5);
  });

  it('checks projects again on schedule, using the stored files', async () => {
    const { project, scan } = await scanned(admin, 'nightly', NEW);
    await server.workers.refresh();
    expect((await admin.projects.scans(project.id)).items).toHaveLength(1);
    await server.db
      .update(scans)
      .set({ createdAt: new Date(Date.now() - 25 * 3_600_000) })
      .where(eq(scans.id, scan.id));
    await server.workers.refresh();
    const latest = await until(async () => {
      const { latestScan } = await admin.projects.get(project.id);
      return latestScan!.id !== scan.id && latestScan;
    });
    expect(latest).toMatchObject({ trigger: 'schedule', status: 'completed' });
    // Not due again.
    await server.workers.refresh();
    expect((await admin.projects.scans(project.id)).items).toHaveLength(2);
  });
});

describe('failures', () => {
  it('does not present an outage as a clean result', async () => {
    server.upstream.down = true;
    try {
      const files = {
        'package-lock.json': JSON.stringify({
          name: 'x',
          lockfileVersion: 3,
          packages: {
            '': { dependencies: { zed: '1' } },
            'node_modules/zed': { version: '1.0.0' },
          },
        }),
      };
      const { scan, report } = await scanned(admin, 'outage', files);
      expect(scan.status).toBe('completed');
      expect(report!.sources.some((s) => /osv/.test(s.source) && s.status === 'failed')).toBe(true);
      expect(report!.dependencies[0]!.gaps.length).toBeGreaterThan(0);
      expect(report!.dependencies[0]!.health.confidence).toBeLessThan(0.5);
    } finally {
      server.upstream.down = false;
    }
  });

  it('picks up scans whose job got lost', async () => {
    const { project } = await scanned(admin, 'lost');
    const row = await server.store.project((await admin.identity()).organization.id, project.id);
    const lost = await server.store.createScan(row, 'api', { files: row.files });
    await server.workers.refresh();
    expect((await admin.scans.get(lost.id)).status).toBe('queued');
    await server.db
      .update(scans)
      .set({ createdAt: new Date(Date.now() - 11 * 60_000) })
      .where(eq(scans.id, lost.id));
    await server.workers.refresh();
    expect((await admin.scans.wait(lost.id, { intervalMs: 20 })).status).toBe('completed');
    // An older scan that finishes late must not replace newer results.
    expect((await admin.projects.get(project.id)).latestScan!.id).not.toBe(lost.id);
  });

  it('creates the first organisation only once', async () => {
    expect(await bootstrap(server.db, 'Again', undefined)).toBeNull();
  });
});

describe('compressed requests', () => {
  const post = (body: Uint8Array | string, encoding: string) =>
    fetch(`${server.url}/api/v1/projects`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${adminToken}`,
        'content-type': 'application/json',
        'content-encoding': encoding,
      },
      body: body as BodyInit,
    });
  it('accepts gzip and nothing else', async () => {
    expect((await post(gzipSync('{"name":"zipped"}'), 'gzip')).status).toBe(201);
    expect((await post('{"name":"br"}', 'br')).status).toBe(415);
    expect((await post('{"name":"not compressed"}', 'gzip')).status).toBe(400);
  });
  it('stops at the limit when a small body expands', async () => {
    // 20 MB of spaces in about 20 kB; the test server allows 5 MB.
    const bomb = gzipSync(`{"name":"${' '.repeat(20 * 1024 * 1024)}"}`);
    expect(bomb.length).toBeLessThan(50_000);
    expect((await post(bomb, 'gzip')).status).toBe(413);
    expect((await fetch(`${server.url}/readyz`)).status).toBe(200);
  });
});

describe('access control', () => {
  it('demands credentials everywhere except for the contract', async () => {
    const anonymous = new DepCheckClient({ baseUrl: server.url });
    expect(await status(anonymous.identity())).toBe(401);
    expect(await status(as('dck_wrong').projects.list())).toBe(401);
    const document = (await (await fetch(`${server.url}/api/v1/openapi.json`)).json()) as {
      paths: object;
    };
    expect(Object.keys(document.paths)).toContain('/api/v1/projects/{id}/graph');
    for (const [path, methods] of Object.entries(document.paths)) {
      for (const method of Object.keys(methods)) {
        if (path === '/api/v1/session' && method === 'post') continue;
        const url = server.url + path.replace(/\{\w+\}/g, '00000000-0000-4000-8000-000000000000');
        const response = await fetch(url, {
          method: method.toUpperCase(),
          headers: { 'content-type': 'application/json' },
          ...(method === 'get' || method === 'delete' ? {} : { body: '{}' }),
        });
        expect([method, path, response.status]).toEqual([method, path, 401]);
      }
    }
  });

  it('enforces roles', async () => {
    const reader = as((await admin.tokens.create({ name: 'r', role: 'reader' })).token);
    const writer = as((await admin.tokens.create({ name: 'w', role: 'writer' })).token);
    expect((await reader.identity()).role).toBe('reader');
    expect(await status(reader.projects.create('x'))).toBe(403);
    expect(await status(writer.projects.create('by-writer'))).toBe(200);
    expect(await status(writer.tokens.create({ name: 'escalate', role: 'admin' }))).toBe(403);
    expect(await status(writer.policy.set({}))).toBe(403);
    expect(await status(writer.webhooks.create('https://example.com', ['scan.completed']))).toBe(
      403,
    );
    expect(await status(reader.tokens.list())).toBe(403);
  });

  it('keeps organisations apart', async () => {
    const { project, scan } = await scanned(admin, 'private');
    const other = as((await server.organization('Other')).token);
    expect((await other.projects.list()).items).toEqual([]);
    const attempts = [
      other.projects.get(project.id),
      other.projects.update(project.id, { name: 'mine' }),
      other.projects.delete(project.id),
      other.projects.scans(project.id),
      other.projects.trends(project.id),
      other.projects.graph(project.id),
      other.projects.insights(project.id),
      other.projects.scan(project.id, { files: OLD }),
      other.scans.get(scan.id),
      other.scans.report(scan.id),
      other.scans.diff(scan.id, scan.id),
      other.policy.get(project.id),
      other.policy.set({}, project.id),
      other.policy.reset(project.id),
      other.projects.compare([project.id, scan.id]),
    ];
    expect(new Set(await Promise.all(attempts.map(status)))).toEqual(new Set([404]));
    expect((await other.organization.overview()).projects).toBe(0);
    expect((await other.organization.inventory()).items).toEqual([]);
  });

  it('never stores or repeats tokens, and honours revocation and expiry', async () => {
    const created = await admin.tokens.create({ name: 'temporary', role: 'reader' });
    const stored = JSON.stringify(await server.db.query.tokens.findMany());
    expect(stored).not.toContain(created.token);
    expect(JSON.stringify(await admin.tokens.list())).not.toContain(created.token);
    const client = as(created.token);
    expect(await status(client.identity())).toBe(200);
    await admin.tokens.revoke(created.id);
    expect(await status(client.identity())).toBe(401);
    const expired = await admin.tokens.create({
      name: 'old',
      role: 'reader',
      expiresAt: '2020-01-01T00:00:00Z',
    });
    expect(await status(as(expired.token).identity())).toBe(401);
    const { token } = await admin.identity();
    expect(await status(admin.tokens.revoke(token.id))).toBe(409);
  });

  it('protects browser sessions', async () => {
    const created = await admin.tokens.create({ name: 'browser', role: 'admin' });
    const login = await fetch(`${server.url}/api/v1/session`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: created.token }),
    });
    const header = login.headers.get('set-cookie')!;
    expect(header).toMatch(/HttpOnly/);
    expect(header).toMatch(/SameSite=Strict/);
    expect(header).not.toContain(created.token);
    const cookie = header.split(';')[0]!;
    const call = (method: string, path: string, headers = {}) =>
      fetch(`${server.url}/api/v1${path}`, {
        method,
        headers: { cookie, 'content-type': 'application/json', ...headers },
        ...(method === 'POST' ? { body: '{"name":"csrf"}' } : {}),
      });
    expect((await call('GET', '/me')).status).toBe(200);
    expect((await call('POST', '/projects')).status).toBe(403);
    expect((await call('POST', '/projects', { 'x-depcheck-client': 'x' })).status).toBe(201);
    await admin.tokens.revoke(created.id);
    expect((await call('GET', '/me')).status).toBe(401);
  });

  it('sends defensive headers', async () => {
    const response = await fetch(`${server.url}/healthz`);
    expect(response.headers.get('content-security-policy')).toContain("default-src 'none'");
    expect(response.headers.get('x-content-type-options')).toBe('nosniff');
    expect((await fetch(`${server.url}/readyz`)).status).toBe(200);
  });
});

describe('policies', () => {
  it('applies project over organisation policy and re-evaluates results', async () => {
    const own = as((await server.organization('Policies')).token);
    const { project, scan } = await scanned(own, 'p');
    expect(scan.policyStatus).toBe('fail');
    expect((await own.policy.get(project.id)).origin).toBe('default');
    const settled = (expected: string) =>
      until(async () => (await own.projects.get(project.id)).latestScan!.policyStatus === expected);

    await own.policy.set({ exceptions: [{ advisory: 'GHSA-parser', reason: 'Not reachable' }] });
    expect((await own.policy.get(project.id)).origin).toBe('organization');
    await settled('pass');
    expect((await own.scans.report(scan.id)).policy.suppressed[0]!.reason).toBe('Not reachable');

    await own.policy.set(
      { rules: parseConfig({ rules: { vulnerabilities: { level: 'warn' } } }).rules },
      project.id,
    );
    await settled('warn');
    await own.policy.reset(project.id);
    await settled('pass');
    expect((await scanned(own, 'p')).scan.policyStatus).toBe('pass');
    expect(await status(own.policy.set({ rules: { nonsense: {} } } as never))).toBe(400);

    // Without any policy on the server, the report's own verdict returns.
    await own.policy.reset();
    await settled('fail');
    expect((await own.policy.get(project.id)).origin).toBe('default');
  });

  it('applies health weights to reports that were scored elsewhere, and back', async () => {
    const own = as((await server.organization('Weights')).token);
    const { project, scan, report } = await scanned(own, 'w');
    const health = async () =>
      (await own.projects.get(project.id)).latestScan!.summary!.healthScore;
    const before = await health();
    await own.policy.set({
      health: {
        weights: {
          security: 0,
          maintenance: 0,
          reliability: 0,
          compatibility: 0,
          license: 1,
          ecosystem: 0,
        },
      },
    });
    await until(async () => (await health()) === 100);
    const parser = (r: ScanReport) => r.dependencies.find((d) => d.name === 'parser')!.health;
    // Caps hold whatever the weights are.
    expect(parser(await own.scans.report(scan.id))).toMatchObject({
      overall: 55,
      adjustments: [{ cap: 55 }],
    });
    await own.policy.reset();
    await until(async () => (await health()) === before);
    expect(await own.scans.report(scan.id)).toEqual(report);
  });
});

describe('organisation views', () => {
  it('aggregates projects', async () => {
    const own = as((await server.organization('Views')).token);
    const a = await scanned(own, 'a');
    const b = await scanned(own, 'b');
    const c = await scanned(own, 'c', NEW);
    const overview = await own.organization.overview();
    expect(overview).toMatchObject({
      projects: 3,
      scannedProjects: 3,
      dependencies: 4,
      policy: { pass: 1, warn: 0, fail: 2 },
      vulnerabilities: { high: 2 },
      licenses: { permissive: 4 },
    });
    expect(overview.sharedVulnerabilities[0]).toMatchObject({
      id: 'GHSA-parser',
      severity: 'high',
      dependencies: ['npm:parser@1.0.0'],
      projects: [{ name: 'a' }, { name: 'b' }],
    });
    expect(overview.sharedDependencies.map((d) => [d.name, d.projects])).toEqual([
      ['parser', 3],
      ['web', 3],
    ]);

    const vulnerable = await own.organization.inventory({ vulnerable: true });
    expect(vulnerable.items).toMatchObject([
      { key: 'npm:parser@1.0.0', vulnerabilities: 1, worstSeverity: 'high' },
    ]);
    expect((await own.organization.inventory({ search: "we%' or 1=1" })).items).toEqual([]);
    const page = await own.organization.inventory({ limit: 3 });
    expect(
      (await own.organization.inventory({ limit: 3, cursor: page.nextCursor! })).items,
    ).toHaveLength(1);

    const comparison = await own.projects.compare([a.project.id, b.project.id, c.project.id]);
    expect(comparison.projects).toHaveLength(3);
    expect(comparison.shared).toMatchObject([
      { name: 'parser', aligned: false },
      { name: 'web', aligned: false },
    ]);
    expect(comparison.projects[0]!.categories.security).toBeTypeOf('number');
    expect(await status(own.projects.compare([a.project.id]))).toBe(400);
  });

  it('serves the graph and what stands out in it', async () => {
    const { project } = await scanned(admin, 'graph');
    const overview = await admin.projects.graph(project.id);
    expect(overview.nodes.map((n) => [n.kind, n.label, n.severity])).toEqual(
      expect.arrayContaining([
        ['project', 'shop', null],
        ['version', 'parser@1.0.0', 'high'],
      ]),
    );
    const focused = await admin.projects.graph(project.id, { focus: 'npm:parser@1.0.0', depth: 1 });
    expect(focused.nodes.map((n) => n.kind).sort()).toEqual(
      [
        'license',
        'maintainer',
        'package',
        'version',
        'version',
        'vulnerability',
        'license',
        'maintainer',
        'package',
      ]
        .filter((k, i, all) => k === 'version' || k === 'package' || all.indexOf(k) === i)
        .sort(),
    );
    expect(await status(admin.projects.graph(project.id, { focus: 'npm:nope@1' }))).toBe(404);
    const found = await admin.projects.insights(project.id);
    expect(found.riskyPaths[0]!.path).toEqual(['project:.', 'npm:web@1.0.0', 'npm:parser@1.0.0']);
  });
});

describe('webhooks', () => {
  it('signs deliveries, retries failures and reports new advisories', async () => {
    const received: { body: string; request: IncomingMessage }[] = [];
    let failures = 0;
    const receiver = createServer((request, response) => {
      let body = '';
      request
        .on('data', (c) => (body += c))
        .on('end', () => {
          received.push({ body, request });
          response.statusCode = failures-- > 0 ? 500 : 204;
          response.end();
        });
    });
    await new Promise<void>((r) => receiver.listen(0, '127.0.0.1', r));
    try {
      const own = as((await server.organization('Hooks')).token);
      const { port } = receiver.address() as { port: number };
      const hook = await own.webhooks.create(`http://127.0.0.1:${port}/x`, [
        'scan.completed',
        'vulnerability.new',
      ]);
      expect(JSON.stringify(await own.webhooks.list())).not.toContain(hook.secret);

      await scanned(own, 'hooked', NEW);
      await until(async () => received.length === 1);
      const [first] = received;
      expect(
        verifyWebhook(
          first!.body,
          first!.request.headers['x-depcheck-signature'] as string,
          hook.secret,
        ),
      ).toBe(true);
      expect(JSON.parse(first!.body)).toMatchObject({
        event: 'scan.completed',
        project: { name: 'hooked' },
        scan: { policyStatus: 'pass' },
      });

      // The project regresses to a vulnerable version.
      await scanned(own, 'hooked', OLD);
      await until(async () => received.length === 3);
      const news = received
        .map((r) => JSON.parse(r.body))
        .find((b) => b.event === 'vulnerability.new');
      expect(news.vulnerabilities).toMatchObject([
        { id: 'GHSA-parser', recommendedVersion: '1.1.0' },
      ]);

      failures = 1;
      await scanned(own, 'hooked', NEW);
      const failed = await until(async () =>
        (await own.webhooks.deliveries(hook.id)).items.find((d) => d.error),
      );
      expect(failed).toMatchObject({ status: 'pending', attempts: 1, responseStatus: 500 });
      await server.workers.deliver(failed.id);
      expect(
        (await own.webhooks.deliveries(hook.id)).items.find((d) => d.id === failed.id),
      ).toMatchObject({ status: 'delivered', attempts: 2 });
    } finally {
      receiver.close();
    }
  });
});

it('limits requests per token', async () => {
  const limited = await startServer({ requestLimit: 3 });
  try {
    const [one, two] = [await limited.organization('L1'), await limited.organization('L2')];
    const call = (token: string) =>
      fetch(`${limited.url}/api/v1/me`, { headers: { authorization: `Bearer ${token}` } });
    for (let i = 0; i < 3; i++) expect((await call(one.token)).status).toBe(200);
    const refused = await call(one.token);
    expect(refused.status).toBe(429);
    expect(Number(refused.headers.get('retry-after'))).toBeGreaterThan(0);
    expect(await refused.json()).toMatchObject({ error: { code: 'RATE_LIMITED' } });
    expect((await call(two.token)).status).toBe(200);
  } finally {
    await limited.stop();
  }
});
