import { randomBytes } from 'node:crypto';
import { MemoryCache } from '@depcheck/ingestion';
import {
  createApp,
  createDatabase,
  createOrganization,
  Jobs,
  migrateDatabase,
  openPool,
  Store,
  WebhookSender,
  Workers,
} from '@depcheck/server';
import { Redis } from 'ioredis';

const DATABASE =
  process.env.TEST_DATABASE_URL ?? 'postgres://postgres:postgres@localhost:5432/depcheck_test';
const REDIS = process.env.TEST_REDIS_URL ?? 'redis://localhost:6379';

const packument = (name: string, versions: Record<string, Record<string, string>>) => ({
  name,
  'dist-tags': { latest: Object.keys(versions).at(-1) },
  maintainers: [{ name: 'ann' }],
  time: Object.fromEntries(Object.keys(versions).map((v) => [v, '2026-01-01T00:00:00Z'])),
  versions: Object.fromEntries(
    Object.entries(versions).map(([version, dependencies]) => [
      version,
      { name, version, license: 'MIT', dependencies },
    ]),
  ),
});

/** A server on real PostgreSQL and Redis, with a synthetic internet. */
export async function startServer({ requestLimit }: { requestLimit?: number } = {}) {
  const pool = openPool(DATABASE);
  await migrateDatabase(pool);
  const db = createDatabase(pool);
  const store = new Store(db, 3);
  const redis = new Redis(REDIS);
  const connection = new Redis(REDIS, { maxRetriesPerRequest: null });
  // Keeps parallel test files apart.
  const prefix = `t${randomBytes(4).toString('hex')}`;
  const jobs = new Jobs(connection, prefix);
  const upstream = { vulnerable: new Set(['parser@1.0.0']), down: false };
  const fetch = async (url: string, init: { body?: string }) => {
    if (upstream.down) return new Response('', { status: 503 });
    if (url.startsWith('https://registry.npmjs.org/web'))
      return Response.json(
        packument('web', { '1.0.0': { parser: '1.0.0' }, '1.1.0': { parser: '1.1.0' } }),
      );
    if (url.startsWith('https://registry.npmjs.org/parser'))
      return Response.json(packument('parser', { '1.0.0': {}, '1.1.0': {} }));
    if (url.endsWith('/advisories/bulk')) return Response.json({});
    if (url.endsWith('/querybatch')) {
      const { queries } = JSON.parse(init.body!) as {
        queries: { package: { name: string }; version: string }[];
      };
      return Response.json({
        results: queries.map((q) =>
          upstream.vulnerable.has(`${q.package.name}@${q.version}`)
            ? { vulns: [{ id: `GHSA-${q.package.name}` }] }
            : {},
        ),
      });
    }
    const id = /\/vulns\/GHSA-(.+)$/.exec(url)?.[1];
    if (id) {
      return Response.json({
        id: `GHSA-${id}`,
        summary: `${id} is broken`,
        database_specific: { severity: 'HIGH' },
        affected: [
          {
            package: { ecosystem: 'npm', name: id },
            ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.1.0' }] }],
          },
        ],
      });
    }
    return new Response('', { status: 404 });
  };
  const sender = new WebhookSender(true);
  const log = { info: () => {}, warn: () => {}, error: () => {} };
  const workers = new Workers({
    store,
    jobs,
    sender,
    redis,
    connection,
    prefix,
    refreshHours: 24,
    log,
    context: {
      cache: new MemoryCache(),
      fetch,
      environment: { DEPCHECK_CACHE_DIR: '/nonexistent' },
    },
  });
  const app = await createApp({
    store,
    jobs,
    redis,
    settings: {
      LOG_LEVEL: 'silent',
      DEPCHECK_INSECURE_COOKIES: true,
      DEPCHECK_TRUSTED_PROXIES: 0,
      DEPCHECK_MAX_BODY_MB: 5,
    },
    ...(requestLimit ? { requestLimit } : {}),
  });
  await app.listen({ port: 0, host: '127.0.0.1' });
  const address = app.server.address() as { port: number };
  return {
    app,
    db,
    store,
    workers,
    upstream,
    jobs,
    url: `http://127.0.0.1:${address.port}`,
    organization: (name = 'Acme') => createOrganization(db, name),
    async stop() {
      await app.close();
      await workers.close();
      await jobs.close();
      await sender.close();
      redis.disconnect();
      connection.disconnect();
      await pool.end();
    },
  };
}
export type TestServer = Awaited<ReturnType<typeof startServer>>;

export const lockfile = (versions: { web: string; parser: string }) =>
  JSON.stringify({
    name: 'shop',
    lockfileVersion: 3,
    packages: {
      '': { name: 'shop', dependencies: { web: `^${versions.web}` } },
      'node_modules/web': { version: versions.web, dependencies: { parser: versions.parser } },
      'node_modules/parser': { version: versions.parser },
    },
  });

export async function until<T>(
  check: () => Promise<T | null | undefined | false>,
  timeoutMs = 10_000,
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await check();
    if (value) return value;
    if (Date.now() > deadline) throw new Error('Timed out');
    await new Promise((r) => setTimeout(r, 25));
  }
}
