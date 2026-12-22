import { ApiError, DepCheckClient, signWebhook, verifyWebhook } from '@depcheck/sdk';
import { describe, expect, it } from 'vitest';

const client = (respond: (url: string, init: RequestInit) => Response) =>
  new DepCheckClient({
    baseUrl: 'https://d.example/',
    token: 't',
    fetch: (async (u: string, i: RequestInit) => respond(u, i)) as typeof fetch,
  });

describe('client', () => {
  it('builds URLs and leaves out undefined parameters', async () => {
    let seen = '';
    const c = client((url) => {
      seen = url;
      return Response.json({ items: [], nextCursor: null });
    });
    await c.projects.list({ limit: 5 });
    expect(seen).toBe('https://d.example/api/v1/projects?limit=5');
    await c.organization.inventory({ search: 'a b&c', vulnerable: true });
    expect(seen).toBe(
      'https://d.example/api/v1/organization/inventory?search=a+b%26c&vulnerable=true',
    );
  });

  it('turns failures into typed errors', async () => {
    const denied = client(() =>
      Response.json({ error: { code: 'FORBIDDEN', message: 'No' } }, { status: 403 }),
    );
    await expect(denied.identity()).rejects.toMatchObject({
      status: 403,
      code: 'FORBIDDEN',
      message: 'No',
    });
    await expect(
      client(() => new Response('<html>', { status: 502 })).identity(),
    ).rejects.toBeInstanceOf(ApiError);
    await expect(
      client(() => new Response(null, { status: 204 })).tokens.revoke('x'),
    ).resolves.toBeUndefined();
  });

  it('waits for a scan to finish', async () => {
    const states = ['queued', 'running', 'completed'];
    const c = client(() => Response.json({ id: 's', status: states.shift() }));
    expect((await c.scans.wait('s', { intervalMs: 1 })).status).toBe('completed');
    const stuck = client(() => Response.json({ id: 's', status: 'queued' }));
    await expect(stuck.scans.wait('s', { intervalMs: 1, timeoutMs: 5 })).rejects.toMatchObject({
      code: 'TIMEOUT',
    });
  });
});

describe('webhook signatures', () => {
  const now = new Date('2026-01-01T00:00:00Z');
  const signature = signWebhook('{"a":1}', 'secret', now);
  it('accepts genuine deliveries only', () => {
    expect(verifyWebhook('{"a":1}', signature, 'secret', { now })).toBe(true);
    expect(verifyWebhook('{"a":2}', signature, 'secret', { now })).toBe(false);
    expect(verifyWebhook('{"a":1}', signature, 'other', { now })).toBe(false);
    expect(
      verifyWebhook('{"a":1}', signature, 'secret', { now: new Date('2026-01-01T00:10:00Z') }),
    ).toBe(false);
    expect(verifyWebhook('{"a":1}', null, 'secret')).toBe(false);
  });
});
