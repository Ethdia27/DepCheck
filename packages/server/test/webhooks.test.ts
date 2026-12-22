import { createServer } from 'node:http';
import { isPublicAddress, readSettings, WebhookSender } from '@depcheck/server';
import { afterAll, describe, expect, it } from 'vitest';

describe('addresses that webhooks may not reach', () => {
  it.each([
    '127.0.0.1',
    '10.1.2.3',
    '172.31.0.1',
    '192.168.1.1',
    '169.254.169.254',
    '100.64.0.1',
    '0.0.0.0',
    '224.0.0.1',
    '255.255.255.255',
    '::1',
    '::',
    'fe80::1',
    'fd00::1',
    '::ffff:127.0.0.1',
    '::ffff:10.0.0.1',
    '64:ff9b::7f00:1',
    '2001:db8::1',
    '2002:7f00:1::',
    'not-an-ip',
  ])('blocks %s', (address) => expect(isPublicAddress(address)).toBe(false));
  it.each(['1.1.1.1', '140.82.112.3', '172.32.0.1', '2606:4700::1111'])('allows %s', (address) =>
    expect(isPublicAddress(address)).toBe(true),
  );
});

describe('sending', () => {
  let hits = 0;
  const server = createServer((_request, response) => {
    hits++;
    response.writeHead(302, { location: 'http://169.254.169.254/' }).end();
  }).listen(0, '127.0.0.1');
  const port = () => (server.address() as { port: number }).port;
  const strict = new WebhookSender();
  const lenient = new WebhookSender(true);
  afterAll(async () => {
    server.close();
    await strict.close();
    await lenient.close();
  });

  it.each(['127.0.0.1', 'localhost', '[::1]', '2130706433', '0x7f.1'])(
    'refuses http://%s before connecting',
    async (host) => {
      const result = await strict.send(`http://${host}:${port()}/`, 'id', {}, 's');
      expect(result).toMatchObject({
        ok: false,
        status: null,
        error: expect.stringMatching(/private address/),
      });
      expect(hits).toBe(0);
    },
  );

  it('does not follow redirects', async () => {
    expect(await lenient.send(`http://127.0.0.1:${port()}/`, 'id', {}, 's')).toEqual({
      ok: false,
      status: 302,
      error: 'HTTP 302',
    });
    expect(hits).toBe(1);
  });
});

it('explains missing settings', () => {
  expect(() => readSettings({ REDIS_URL: 'redis://x' })).toThrow(/DATABASE_URL/);
  expect(() =>
    readSettings({ DATABASE_URL: 'a', REDIS_URL: 'b', DEPCHECK_ADMIN_TOKEN: 'short' }),
  ).toThrow(/DEPCHECK_ADMIN_TOKEN/);
  expect(
    readSettings({ DATABASE_URL: 'a', REDIS_URL: 'b', DEPCHECK_INSECURE_COOKIES: 'false' })
      .DEPCHECK_INSECURE_COOKIES,
  ).toBe(false);
});
