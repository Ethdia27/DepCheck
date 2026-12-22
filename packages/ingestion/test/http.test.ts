import { mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import {
  type FetchLike,
  FileCache,
  HttpClient,
  type HttpClientOptions,
  LocalRateLimiter,
  MemoryCache,
  TieredCache,
  toGap,
} from '@depcheck/ingestion';
import { afterEach, describe, expect, it } from 'vitest';

const URL_A = 'https://registry.example/a';
const START = Date.parse('2026-01-01T00:00:00Z');

function setup(
  responses: (Response | Error | (() => Response))[],
  options: HttpClientOptions = {},
) {
  const clock = {
    time: START,
    slept: [] as number[],
    now: () => clock.time,
    sleep: async (ms: number) => {
      clock.slept.push(ms);
      clock.time += ms;
    },
  };
  const calls: { url: string; headers: Record<string, string> }[] = [];
  const fetch: FetchLike = async (url, init) => {
    calls.push({ url, headers: init.headers });
    const next = responses.shift();
    if (next === undefined) throw new Error('unexpected request');
    if (next instanceof Error) throw next;
    return typeof next === 'function' ? next() : next;
  };
  return { clock, calls, http: new HttpClient({ fetch, clock, ...options }) };
}
const json = (body: unknown, init?: ResponseInit) => new Response(JSON.stringify(body), init);
const get = (http: HttpClient, url = URL_A) => http.getJson<{ n: number }>(url, { source: 'test' });

describe('caching', () => {
  it('serves fresh entries without another request and records provenance', async () => {
    const { http, calls } = setup([json({ n: 1 })]);
    const first = await get(http);
    const second = await get(http);
    expect(calls).toHaveLength(1);
    expect(first.provenance).toEqual({
      source: 'test',
      url: URL_A,
      fetchedAt: '2026-01-01T00:00:00.000Z',
      cached: false,
    });
    expect(second).toMatchObject({ value: { n: 1 }, provenance: { cached: true } });
  });

  it('revalidates expired entries with the stored validator', async () => {
    const { http, calls, clock } = setup([
      json({ n: 1 }, { headers: { etag: '"v1"' } }),
      new Response(null, { status: 304 }),
    ]);
    await get(http);
    clock.time += 25 * 3600_000;
    expect((await get(http)).value).toEqual({ n: 1 });
    expect(calls[1]!.headers['if-none-match']).toBe('"v1"');
  });

  it('serves stale data, marked as such, when the provider is down', async () => {
    const { http, clock } = setup([json({ n: 1 }), new Error('down')], { retries: 0 });
    await get(http);
    clock.time += 25 * 3600_000;
    expect(await get(http)).toMatchObject({ value: { n: 1 }, provenance: { stale: true } });
  });

  it('coalesces identical concurrent requests', async () => {
    const { http, calls } = setup([json({ n: 1 })]);
    await Promise.all([get(http), get(http), get(http)]);
    expect(calls).toHaveLength(1);
  });

  it('remembers missing resources', async () => {
    const { http, calls } = setup([new Response('', { status: 404 })]);
    await expect(get(http)).rejects.toMatchObject({ code: 'NOT_FOUND' });
    await expect(get(http)).rejects.toMatchObject({ code: 'NOT_FOUND' });
    expect(calls).toHaveLength(1);
  });

  it('keeps responses fetched with different credentials apart', async () => {
    const { http, calls } = setup([json({ n: 1 }), json({ n: 2 })]);
    const as = (token: string) =>
      http.getJson(URL_A, { source: 'test', headers: { authorization: token } });
    expect((await as('a')).value).toEqual({ n: 1 });
    expect((await as('b')).value).toEqual({ n: 2 });
    expect(calls).toHaveLength(2);
  });

  it('caches the reduced form of a response', async () => {
    const { http } = setup([json({ n: 1, noise: 'x'.repeat(100) })]);
    const reduce = { id: 'n-v1', fn: (body: string) => (JSON.parse(body) as { n: number }).n };
    expect((await http.getJson(URL_A, { source: 't', reduce })).value).toBe(1);
    expect((await http.getJson(URL_A, { source: 't', reduce })).value).toBe(1);
  });
});

describe('failure handling', () => {
  it('retries transient failures with growing delays', async () => {
    const { http, calls, clock } = setup([
      new Error('ECONNRESET'),
      new Response('', { status: 503 }),
      json({ n: 1 }),
    ]);
    expect((await get(http)).value).toEqual({ n: 1 });
    expect(calls).toHaveLength(3);
    expect(clock.slept[1]!).toBeGreaterThanOrEqual(500);
  });

  it('does not retry client errors', async () => {
    const { http, calls } = setup([new Response('', { status: 401 })]);
    await expect(get(http)).rejects.toMatchObject({ code: 'SOURCE_UNAVAILABLE' });
    expect(calls).toHaveLength(1);
  });

  it('waits exactly as long as Retry-After asks', async () => {
    const { http, clock } = setup([
      new Response('', { status: 429, headers: { 'retry-after': '7' } }),
      json({ n: 1 }),
    ]);
    await get(http);
    expect(clock.slept).toEqual([7000]);
  });

  it('holds back all requests to a host that asks to slow down', async () => {
    let allowedFrom = START;
    const answer = () => {
      // A server that lets three requests through every three seconds.
      if (served < 3) return ++served && json({ n: 1 });
      if (clock.time < allowedFrom + 3000) return new Response('', { status: 429 });
      allowedFrom = clock.time;
      served = 1;
      return json({ n: 1 });
    };
    let served = 0;
    const { http, calls, clock } = setup(
      Array.from({ length: 40 }, () => answer),
      { hostPolicies: { 'registry.example': { concurrency: 2 } } },
    );
    const names = Array.from({ length: 12 }, (_, i) => `${URL_A}${i}`);
    const results = await Promise.all(names.map((url) => get(http, url)));
    expect(results).toHaveLength(12);
    // At most: between two of the four windows, one request that is under way hits the
    // limit, and both slots try once too early after the first, shorter pause.
    expect(calls.length).toBeLessThanOrEqual(12 + 3 * (1 + 2));
  });

  it.each([{}, { 'retry-after': '0' }])(
    'gives up on a host that keeps limiting requests (%o)',
    async (headers) => {
      const limited = () => new Response('', { status: 429, headers });
      const { http, calls, clock } = setup([limited, limited, limited, limited]);
      await expect(get(http)).rejects.toMatchObject({
        code: 'RATE_LIMITED',
        message: expect.stringContaining('rate limit reached; paused until'),
      });
      await expect(get(http, `${URL_A}2`)).rejects.toMatchObject({ code: 'RATE_LIMITED' });
      expect(calls).toHaveLength(4);
      expect(clock.slept).toEqual([2000, 4000, 8000]);
    },
  );

  it('skips optional requests that would wait too long', async () => {
    const { http, calls } = setup(
      Array.from({ length: 5 }, () => () => json({ n: 1 })),
      { hostPolicies: { 'registry.example': { requestsPerSecond: 1, burst: 1, concurrency: 1 } } },
    );
    const results = await Promise.allSettled(
      [0, 1, 2, 3, 4].map((i) => http.getJson(`${URL_A}${i}`, { source: 'test', maxWaitMs: 2500 })),
    );
    expect(results.map((r) => r.status)).toEqual([
      ...Array(3).fill('fulfilled'),
      ...Array(2).fill('rejected'),
    ]);
    expect(results[4]).toMatchObject({ reason: { code: 'RATE_LIMITED' } });
    expect(calls).toHaveLength(3);
  });

  it('stops calling a host whose quota is exhausted until it resets', async () => {
    const reset = START / 1000 + 3600;
    const { http, calls, clock } = setup([
      new Response('', {
        status: 403,
        headers: { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': String(reset) },
      }),
      json({ n: 2 }),
    ]);
    await expect(get(http)).rejects.toMatchObject({ code: 'RATE_LIMITED' });
    await expect(get(http, `${URL_A}2`)).rejects.toMatchObject({ code: 'RATE_LIMITED' });
    expect(calls).toHaveLength(1);
    clock.time += 3600_000;
    expect((await get(http)).value).toEqual({ n: 2 });
  });

  it('opens the circuit after repeated failures and recovers later', async () => {
    const down = () => new Response('', { status: 500 });
    const { http, calls, clock } = setup([down, down, down, down, down, () => json({ n: 1 })], {
      retries: 0,
    });
    for (let i = 0; i < 5; i++) await expect(get(http, `${URL_A}${i}`)).rejects.toThrow();
    await expect(get(http)).rejects.toThrow(/keeps failing \(HTTP 500\); paused/);
    expect(calls).toHaveLength(5);
    clock.time += 31_000;
    expect((await get(http)).value).toEqual({ n: 1 });
  });

  it('reports malformed bodies instead of caching them', async () => {
    const { http } = setup([new Response('<html>'), json({ n: 1 })]);
    await expect(get(http)).rejects.toMatchObject({ code: 'INVALID_RESPONSE' });
    expect((await get(http)).value).toEqual({ n: 1 });
  });

  it('refuses oversized responses', async () => {
    const { http } = setup([new Response('x'.repeat(2000))], { maxResponseBytes: 1000 });
    await expect(get(http)).rejects.toThrow(/exceeds 1000 bytes/);
  });

  it('never touches the network offline', async () => {
    const { http, calls } = setup([], { offline: true });
    await expect(get(http)).rejects.toMatchObject({ code: 'OFFLINE' });
    expect(calls).toHaveLength(0);
    // A gap must not look like a complete answer.
    expect(http.statistics()[0]).toMatchObject({ detail: expect.stringMatching(/^Offline: \d+/) });
    expect(http.statistics()[0]!.status).not.toBe('ok');
  });

  it('survives a broken cache', async () => {
    const broken = {
      get: async () => Promise.reject(new Error('redis down')),
      set: async () => Promise.reject(new Error('redis down')),
    };
    const { http } = setup([json({ n: 1 })], { cache: broken });
    expect((await get(http)).value).toEqual({ n: 1 });
  });

  it('summarises source health', async () => {
    const { http } = setup([json({ n: 1 }), new Response('', { status: 400 })]);
    await get(http);
    await get(http);
    await get(http, `${URL_A}2`).catch(() => {});
    expect(http.statistics()).toMatchObject([
      { source: 'test', status: 'partial', requests: 2, cacheHits: 1 },
    ]);
  });

  it('describes failures as data gaps', async () => {
    const { http } = setup([new Response('', { status: 404 })]);
    const error = await get(http).catch((e: unknown) => e);
    expect(toGap('license', 'npm', error)).toMatchObject({ field: 'license', reason: 'not-found' });
  });
});

describe('rate limiting', () => {
  it('allows the burst and then paces requests', async () => {
    let now = 0;
    const limiter = new LocalRateLimiter({ now: () => now, sleep: async () => {} });
    const policy = { requestsPerSecond: 2, burst: 3 };
    const delays = [];
    for (let i = 0; i < 5; i++) delays.push(await limiter.reserve('h', policy));
    expect(delays).toEqual([0, 0, 0, 500, 1000]);
    now = 10_000;
    expect(await limiter.reserve('h', policy)).toBe(0);
  });

  it('applies host policies', async () => {
    const { http, clock } = setup([json({}), json({}), json({})], {
      hostPolicies: { 'registry.example': { requestsPerSecond: 1, burst: 1, concurrency: 5 } },
    });
    await Promise.all([1, 2, 3].map((n) => get(http, `${URL_A}${n}`)));
    expect(clock.slept.reduce((a, b) => a + b, 0)).toBeGreaterThanOrEqual(1000);
  });
});

describe('cache stores', () => {
  let directory: string | undefined;
  afterEach(async () => {
    if (directory) await rm(directory, { recursive: true, force: true });
  });
  const entry = (body: string) => ({ body, storedAt: 1, expiresAt: Date.now() + 60_000 });

  it('evicts least recently used entries', async () => {
    const cache = new MemoryCache(400);
    for (const k of ['a', 'b', 'c', 'd']) await cache.set(k, entry('x'.repeat(100)));
    await cache.get('a');
    await cache.set('e', entry('x'.repeat(100)));
    expect(await cache.get('b')).toBeNull();
    expect(await cache.get('a')).not.toBeNull();
  });

  it('round-trips through files, ignores corruption and leaves no temporaries', async () => {
    directory = await mkdtemp(path.join(tmpdir(), 'depcheck-cache-'));
    const cache = new FileCache(directory);
    await cache.set('k', entry('hello'), 60);
    expect((await cache.get('k'))?.body).toBe('hello');
    const files = (await readdir(directory, { recursive: true })).filter((f) => f.includes('.'));
    expect(files).toHaveLength(1);
    await writeFile(path.join(directory, files[0]!), '{"body":');
    expect(await cache.get('k')).toBeNull();
    await cache.set('gone', entry('x'), -1);
    expect(await cache.get('gone')).toBeNull();
  });

  it('back-fills faster tiers', async () => {
    const [fast, slow] = [new MemoryCache(), new MemoryCache()];
    await slow.set('k', entry('v'));
    expect((await new TieredCache([fast, slow]).get('k'))?.body).toBe('v');
    expect((await fast.get('k'))?.body).toBe('v');
  });
});
