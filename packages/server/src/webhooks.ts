import { lookup } from 'node:dns';
import { BlockList, isIP, type LookupFunction } from 'node:net';
import { errorMessage } from '@depcheck/core';
import { SIGNATURE_HEADER, signWebhook } from '@depcheck/sdk';
import { Agent, request } from 'undici';

/** Addresses that belong to the host, its network or a cloud's metadata API. */
const blocked = new BlockList();
for (const [net, prefix] of [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
] as const) {
  blocked.addSubnet(net, prefix, 'ipv4');
}
// Everything outside 2000::/3 is special purpose; these are exceptions inside.
const globalUnicast = new BlockList();
globalUnicast.addSubnet('2000::', 3, 'ipv6');
for (const [net, prefix] of [
  ['2001::', 23],
  ['2001:db8::', 32],
  ['2002::', 16],
  ['3fff::', 20],
] as const) {
  blocked.addSubnet(net, prefix, 'ipv6');
}

export function isPublicAddress(address: string): boolean {
  const version = isIP(address);
  if (version === 4) return !blocked.check(address, 'ipv4');
  if (version === 6) {
    return globalUnicast.check(address, 'ipv6') && !blocked.check(address, 'ipv6');
  }
  return false;
}

/**
 * Validates the address that the socket will really use. Checking the name
 * beforehand would leave room for DNS to answer differently the second time.
 */
const publicLookup: LookupFunction = (hostname, options, callback) => {
  lookup(hostname, { ...options, all: true }, (error, addresses) => {
    if (error) return callback(error, '', 0);
    const [first] = addresses;
    if (!first || !addresses.every((a) => isPublicAddress(a.address))) {
      return callback(new Error(`${hostname} resolves to a private address`), '', 0);
    }
    if (options.all) return callback(null, addresses);
    callback(null, first.address, first.family);
  });
};

export interface DeliveryResult {
  ok: boolean;
  status: number | null;
  error: string | null;
}

export class WebhookSender {
  readonly #agent: Agent;
  constructor(private readonly allowPrivate = false) {
    this.#agent = new Agent({
      connect: { timeout: 5000, ...(allowPrivate ? {} : { lookup: publicLookup }) },
      headersTimeout: 10_000,
      bodyTimeout: 10_000,
    });
  }

  async send(url: string, id: string, payload: unknown, secret: string): Promise<DeliveryResult> {
    const body = JSON.stringify(payload);
    try {
      const { hostname } = new URL(url);
      const literal = hostname.replace(/^\[|\]$/g, '');
      // Literal addresses never reach the lookup function.
      if (!this.allowPrivate && isIP(literal) && !isPublicAddress(literal)) {
        throw new Error(`${literal} is a private address`);
      }
      // Redirects are not followed: they could lead back inside.
      const response = await request(url, {
        method: 'POST',
        dispatcher: this.#agent,
        headers: {
          'content-type': 'application/json',
          'user-agent': 'DepCheck-Webhook/1',
          'x-depcheck-delivery': id,
          [SIGNATURE_HEADER]: signWebhook(body, secret),
        },
        body,
      });
      await response.body.dump({ limit: 64 * 1024, signal: AbortSignal.timeout(10_000) });
      const ok = response.statusCode >= 200 && response.statusCode < 300;
      return {
        ok,
        status: response.statusCode,
        error: ok ? null : `HTTP ${response.statusCode}`,
      };
    } catch (error) {
      return { ok: false, status: null, error: errorMessage(error).slice(0, 500) };
    }
  }

  close(): Promise<void> {
    return this.#agent.close();
  }
}
