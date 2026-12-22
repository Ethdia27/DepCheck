import { createHash } from 'node:crypto';
import {
  DepCheckError,
  errorMessage,
  type Provenance,
  type Sourced,
  type SourceStatus,
} from '@depcheck/core';
import { EnvHttpProxyAgent, fetch as undiciFetch } from 'undici';
import { type CacheEntry, type CacheStore, MemoryCache } from './cache.js';
import {
  type Clock,
  DEFAULT_HOST_POLICIES,
  FALLBACK_HOST_POLICY,
  type HostPolicy,
  LocalRateLimiter,
  type RateLimiter,
  Semaphore,
  systemClock,
} from './rate-limit.js';

export type FetchLike = (
  url: string,
  init: { method: string; headers: Record<string, string>; body?: string; signal: AbortSignal },
) => Promise<Response>;

export interface HttpClientOptions {
  cache?: CacheStore;
  rateLimiter?: RateLimiter;
  hostPolicies?: Record<string, HostPolicy>;
  fetch?: FetchLike;
  clock?: Clock;
  userAgent?: string;
  timeoutMs?: number;
  retries?: number;
  /** Never touch the network; serve from cache or fail with `OFFLINE`. */
  offline?: boolean;
  /** Default freshness lifetime. */
  ttlSeconds?: number;
  /** How long expired entries are kept for revalidation and stale fallback. */
  staleSeconds?: number;
  /** Longest a single retry may wait; longer server demands fail fast. */
  maxRetryDelayMs?: number;
  maxResponseBytes?: number;
}

export interface RequestOptions<T> {
  /** Source id used in provenance and statistics. */
  source: string;
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: string;
  ttlSeconds?: number;
  /**
   * Shrinks a response before it is cached. Bump `id` whenever the function
   * changes so that old cache entries are not reused.
   */
  reduce?: { id: string; fn: (body: string) => T };
  /**
   * Skips the request if rate limits hold it back for longer. For data that is
   * nice to have, but not worth a slow scan.
   */
  maxWaitMs?: number;
}

interface HostState {
  policy: HostPolicy;
  semaphore: Semaphore;
  /** Consecutive failures, for the circuit breaker. */
  failures: number;
  blockedUntil: number;
  blockReason: 'rate-limited' | 'failing' | null;
  /** What the last failure was, e.g. `HTTP 503`. */
  lastFailure: string;
  /** No request goes out before this, because the host asked to slow down. */
  resumeAt: number;
  /** Pauses since the last success. */
  pauses: number;
}

interface Counter {
  requests: number;
  cacheHits: number;
  successes: number;
  failures: number;
  /** Lookups that an offline scan could not answer. */
  offlineMisses: number;
  lastError?: string;
}

const RETRYABLE = new Set([408, 425, 429, 500, 502, 503, 504]);
const BREAKER_THRESHOLD = 5;
const BREAKER_COOLDOWN_MS = 30_000;
/** Pause after a rate limit response that names no delay; doubles each time. */
const LIMIT_PAUSE_MS = 2000;
const MAX_LIMIT_PAUSES = 3;
const NOT_FOUND_TTL_SECONDS = 3600;

const PRIVATE_HEADERS = new Set(['authorization', 'apikey', 'private-token', 'x-api-key']);

function cacheKey(url: string, options: RequestOptions<unknown>): string {
  const hash = createHash('sha256').update(options.body ?? '');
  // Responses fetched with credentials must never be served to other callers.
  for (const [name, value] of Object.entries(options.headers ?? {}).sort()) {
    if (PRIVATE_HEADERS.has(name.toLowerCase())) hash.update(`\n${name}:${value}`);
  }
  return `${options.method ?? 'GET'} ${url} ${options.reduce?.id ?? 'raw'} ${hash.digest('hex').slice(0, 24)}`;
}

/** Delay demanded by the server, from `Retry-After` or `X-RateLimit-Reset`. */
export function serverDelay(headers: Headers, now: number): number | null {
  const retryAfter = headers.get('retry-after');
  if (retryAfter) {
    const seconds = Number(retryAfter);
    if (Number.isFinite(seconds)) return Math.max(0, seconds * 1000);
    const date = Date.parse(retryAfter);
    if (!Number.isNaN(date)) return Math.max(0, date - now);
  }
  if (headers.get('x-ratelimit-remaining') === '0') {
    const reset = Number(headers.get('x-ratelimit-reset'));
    if (Number.isFinite(reset) && reset > 0) return Math.max(0, reset * 1000 - now);
  }
  return null;
}

let sharedAgent: EnvHttpProxyAgent | undefined;
const defaultFetch: FetchLike = async (url, init) => {
  // Honours HTTP_PROXY, HTTPS_PROXY and NO_PROXY, unlike the global fetch.
  sharedAgent ??= new EnvHttpProxyAgent();
  return (await undiciFetch(url, { ...init, dispatcher: sharedAgent })) as unknown as Response;
};

/**
 * The only way DepCheck talks to external providers. It coalesces identical
 * requests, caches and revalidates, paces calls per host, retries transient
 * failures and falls back to stale data when a provider is down.
 */
export class HttpClient {
  readonly #cache: CacheStore;
  readonly #limiter: RateLimiter;
  readonly #fetch: FetchLike;
  readonly #clock: Clock;
  readonly #hosts = new Map<string, HostState>();
  readonly #inflight = new Map<string, Promise<Sourced<unknown>>>();
  readonly #counters = new Map<string, Counter>();
  readonly #options: Required<
    Pick<
      HttpClientOptions,
      | 'userAgent'
      | 'timeoutMs'
      | 'retries'
      | 'offline'
      | 'ttlSeconds'
      | 'staleSeconds'
      | 'maxRetryDelayMs'
      | 'maxResponseBytes'
    >
  >;
  readonly #policies: Record<string, HostPolicy>;

  constructor(options: HttpClientOptions = {}) {
    this.#cache = options.cache ?? new MemoryCache();
    this.#clock = options.clock ?? systemClock;
    this.#limiter = options.rateLimiter ?? new LocalRateLimiter(this.#clock);
    this.#fetch = options.fetch ?? defaultFetch;
    this.#policies = { ...DEFAULT_HOST_POLICIES, ...options.hostPolicies };
    this.#options = {
      userAgent: options.userAgent ?? 'depcheck-intelligence',
      timeoutMs: options.timeoutMs ?? 20_000,
      retries: options.retries ?? 3,
      offline: options.offline ?? false,
      ttlSeconds: options.ttlSeconds ?? 24 * 3600,
      staleSeconds: options.staleSeconds ?? 14 * 24 * 3600,
      maxRetryDelayMs: options.maxRetryDelayMs ?? 30_000,
      maxResponseBytes: options.maxResponseBytes ?? 100 * 1024 * 1024,
    };
  }

  get offline(): boolean {
    return this.#options.offline;
  }

  setHostPolicy(host: string, policy: HostPolicy): void {
    this.#policies[host] = policy;
    this.#hosts.delete(host);
  }

  getJson<T>(url: string, options: RequestOptions<T>): Promise<Sourced<T>> {
    return this.request(url, {
      ...options,
      headers: { accept: 'application/json', ...options.headers },
    });
  }

  postJson<T>(url: string, body: unknown, options: RequestOptions<T>): Promise<Sourced<T>> {
    return this.request(url, {
      ...options,
      method: 'POST',
      body: JSON.stringify(body),
      headers: {
        accept: 'application/json',
        'content-type': 'application/json',
        ...options.headers,
      },
    });
  }

  getText(url: string, options: RequestOptions<string>): Promise<Sourced<string>> {
    return this.request(url, { reduce: { id: 'text', fn: (body) => body }, ...options });
  }

  async request<T>(url: string, options: RequestOptions<T>): Promise<Sourced<T>> {
    const key = cacheKey(url, options);
    const existing = this.#inflight.get(key);
    if (existing) return existing as Promise<Sourced<T>>;
    const promise = this.#load(url, key, options);
    this.#inflight.set(key, promise);
    try {
      return await promise;
    } finally {
      this.#inflight.delete(key);
    }
  }

  /** Per-source request statistics since construction. */
  statistics(): SourceStatus[] {
    return [...this.#counters].map(([source, c]) => ({
      source,
      status:
        c.failures + c.offlineMisses === 0
          ? 'ok'
          : c.successes + c.cacheHits > 0
            ? 'partial'
            : c.failures > 0
              ? 'failed'
              : 'disabled',
      requests: c.requests,
      cacheHits: c.cacheHits,
      ...(c.lastError
        ? { detail: c.lastError }
        : c.offlineMisses > 0
          ? { detail: `Offline: ${c.offlineMisses} lookups were not in the cache` }
          : {}),
    }));
  }

  #counter(source: string): Counter {
    let counter = this.#counters.get(source);
    if (!counter) {
      counter = { requests: 0, cacheHits: 0, successes: 0, failures: 0, offlineMisses: 0 };
      this.#counters.set(source, counter);
    }
    return counter;
  }

  #host(hostname: string): HostState {
    let state = this.#hosts.get(hostname);
    if (!state) {
      const policy = this.#policies[hostname] ?? FALLBACK_HOST_POLICY;
      state = {
        policy,
        semaphore: new Semaphore(policy.concurrency ?? 8),
        failures: 0,
        blockedUntil: 0,
        blockReason: null,
        lastFailure: '',
        resumeAt: 0,
        pauses: 0,
      };
      this.#hosts.set(hostname, state);
    }
    return state;
  }

  async #readCache(key: string): Promise<CacheEntry | null> {
    try {
      return await this.#cache.get(key);
    } catch {
      return null; // A broken cache must not break a scan.
    }
  }

  async #writeCache(key: string, entry: CacheEntry): Promise<void> {
    const retain = (entry.expiresAt - entry.storedAt) / 1000 + this.#options.staleSeconds;
    try {
      await this.#cache.set(key, entry, retain);
    } catch {
      // Same as above: caching is an optimisation.
    }
  }

  async #load<T>(url: string, key: string, options: RequestOptions<T>): Promise<Sourced<T>> {
    const counter = this.#counter(options.source);
    const cached = await this.#readCache(key);
    if (cached && cached.expiresAt > this.#clock.now()) {
      counter.cacheHits++;
      return this.#fromCache<T>(url, options, cached, false);
    }
    if (this.#options.offline) {
      if (cached) {
        counter.cacheHits++;
        return this.#fromCache<T>(url, options, cached, true);
      }
      counter.offlineMisses++;
      throw new DepCheckError('OFFLINE', `Offline and not cached: ${url}`);
    }

    try {
      const result = await this.#fetchFresh(url, key, options, cached);
      counter.successes++;
      return result;
    } catch (error) {
      if (error instanceof DepCheckError && error.code === 'NOT_FOUND') {
        counter.successes++;
        throw error;
      }
      counter.failures++;
      counter.lastError = errorMessage(error);
      if (cached) return this.#fromCache<T>(url, options, cached, true);
      throw error;
    }
  }

  #fromCache<T>(
    url: string,
    options: RequestOptions<T>,
    entry: CacheEntry,
    stale: boolean,
  ): Sourced<T> {
    if (entry.notFound) throw new DepCheckError('NOT_FOUND', `Not found: ${url}`);
    return {
      value: JSON.parse(entry.body) as T,
      provenance: this.#provenance(url, options.source, entry.storedAt, true, stale),
    };
  }

  #provenance(
    url: string,
    source: string,
    fetchedAt: number,
    cached: boolean,
    stale = false,
  ): Provenance {
    return {
      source,
      url,
      fetchedAt: new Date(fetchedAt).toISOString(),
      cached,
      ...(stale ? { stale } : {}),
    };
  }

  async #fetchFresh<T>(
    url: string,
    key: string,
    options: RequestOptions<T>,
    cached: CacheEntry | null,
  ): Promise<Sourced<T>> {
    const ttl = (options.ttlSeconds ?? this.#options.ttlSeconds) * 1000;
    const headers: Record<string, string> = {
      'user-agent': this.#options.userAgent,
      ...options.headers,
    };
    if (cached?.etag) headers['if-none-match'] = cached.etag;
    if (cached?.lastModified) headers['if-modified-since'] = cached.lastModified;

    const response = await this.#send(url, options, headers);
    const now = this.#clock.now();

    if (response.status === 304 && cached) {
      const refreshed = { ...cached, expiresAt: now + ttl };
      await this.#writeCache(key, refreshed);
      return this.#fromCache<T>(url, options, refreshed, false);
    }
    if (response.status === 404 || response.status === 410) {
      await this.#writeCache(key, {
        body: '',
        storedAt: now,
        expiresAt: now + Math.min(ttl, NOT_FOUND_TTL_SECONDS * 1000),
        notFound: true,
      });
      throw new DepCheckError('NOT_FOUND', `Not found: ${url}`);
    }

    let value: T;
    try {
      value = options.reduce ? options.reduce.fn(response.body) : (JSON.parse(response.body) as T);
    } catch (error) {
      if (error instanceof DepCheckError) throw error;
      throw new DepCheckError('INVALID_RESPONSE', `Unexpected response from ${url}`, {
        cause: error,
      });
    }
    const etag = response.headers.get('etag');
    const lastModified = response.headers.get('last-modified');
    await this.#writeCache(key, {
      body: options.reduce ? JSON.stringify(value) : response.body,
      storedAt: now,
      expiresAt: now + ttl,
      ...(etag ? { etag } : {}),
      ...(lastModified ? { lastModified } : {}),
    });
    return { value, provenance: this.#provenance(url, options.source, now, false) };
  }

  #assertAvailable(host: HostState, hostname: string): void {
    if (host.blockedUntil <= this.#clock.now()) return;
    const until = new Date(host.blockedUntil).toISOString();
    throw host.blockReason === 'rate-limited'
      ? new DepCheckError('RATE_LIMITED', `${hostname} rate limit reached; paused until ${until}`)
      : new DepCheckError(
          'SOURCE_UNAVAILABLE',
          `${hostname} keeps failing (${host.lastFailure}); paused until ${until}`,
        );
  }

  async #send(
    url: string,
    options: RequestOptions<unknown>,
    headers: Record<string, string>,
  ): Promise<{ status: number; headers: Headers; body: string }> {
    const { hostname } = new URL(url);
    const host = this.#host(hostname);
    const counter = this.#counter(options.source);

    // Being asked to wait is not a failure, so it has a more generous limit.
    let failed = 0;
    let postponed = 0;
    const { maxWaitMs = Infinity } = options;
    const deadline = this.#clock.now() + maxWaitMs;
    const wait = async (ms: number) => {
      if (this.#clock.now() + ms > deadline) {
        throw new DepCheckError(
          'RATE_LIMITED',
          `${hostname} accepts few requests at a time; skipped what would take over ${maxWaitMs / 1000} s`,
        );
      }
      if (ms > 0) await this.#clock.sleep(ms);
    };
    for (;;) {
      const outcome = await host.semaphore.run(async () => {
        this.#assertAvailable(host, hostname);
        await wait(0);
        const { requestsPerSecond, burst = 1 } = host.policy;
        if (requestsPerSecond) {
          const delay = await this.#limiter.reserve(hostname, { requestsPerSecond, burst });
          await wait(delay);
          this.#assertAvailable(host, hostname);
        }
        while (host.resumeAt > this.#clock.now()) {
          await wait(host.resumeAt - this.#clock.now());
          this.#assertAvailable(host, hostname);
        }
        counter.requests++;
        const sentAt = this.#clock.now();
        try {
          const response = await this.#fetch(url, {
            method: options.method ?? 'GET',
            headers,
            ...(options.body === undefined ? {} : { body: options.body }),
            signal: AbortSignal.timeout(this.#options.timeoutMs),
          });
          // Before the slot is free, or the next request would slip through.
          const { demanded, limited } = this.#noteLimit(host, hostname, response, sentAt);
          return {
            status: response.status,
            headers: response.headers,
            body: await this.#readBody(response, url),
            demanded,
            limited,
          };
        } catch (error) {
          if (error instanceof DepCheckError) throw error;
          return { error };
        }
      });

      if (!('error' in outcome)) {
        const { status } = outcome;
        if ((status >= 200 && status < 300) || status === 304 || status === 404 || status === 410) {
          host.failures = 0;
          return outcome;
        }
      }

      const { status, demanded, limited } =
        'error' in outcome ? { status: null, demanded: null, limited: false } : outcome;
      const reason = 'error' in outcome ? describeCause(outcome.error) : `HTTP ${status}`;
      const retryable = status === null || limited || RETRYABLE.has(status);
      if (!retryable) {
        throw new DepCheckError(
          'SOURCE_UNAVAILABLE',
          `${hostname} refused the request (${reason})`,
        );
      }
      const attempts = failed + postponed + 1;
      const { retries } = this.#options;
      if (limited ? ++postponed > retries * 3 : ++failed > retries) {
        if (++host.failures >= BREAKER_THRESHOLD) {
          host.blockedUntil = this.#clock.now() + BREAKER_COOLDOWN_MS;
          host.blockReason = 'failing';
          host.lastFailure = reason;
          host.failures = 0;
        }
        throw new DepCheckError(
          limited ? 'RATE_LIMITED' : 'SOURCE_UNAVAILABLE',
          `${hostname} failed after ${attempts} attempts (${reason})`,
        );
      }
      if (limited) continue;
      const backoff = Math.min(500 * 2 ** (failed - 1), this.#options.maxRetryDelayMs);
      await this.#clock.sleep(demanded ?? backoff * (0.5 + Math.random() / 2));
    }
  }

  /** Slows everybody down when a host asks for it, not only one request. */
  #noteLimit(
    host: HostState,
    hostname: string,
    { ok, status, headers }: Response,
    sentAt: number,
  ): { demanded: number | null; limited: boolean } {
    const now = this.#clock.now();
    const demanded = serverDelay(headers, now);
    const limited = status === 429 || (status === 403 && demanded !== null);
    // Answers to requests that were already under way say nothing new.
    const current = sentAt >= host.resumeAt;
    if (ok && current) host.pauses = 0;
    if (!limited) return { demanded, limited };

    const { maxRetryDelayMs } = this.#options;
    if (demanded !== null && demanded > maxRetryDelayMs) {
      host.blockedUntil = now + demanded;
    } else if (current && ++host.pauses > MAX_LIMIT_PAUSES) {
      host.pauses = 0;
      host.blockedUntil = now + BREAKER_COOLDOWN_MS;
    } else if (current) {
      host.resumeAt =
        // npm refuses requests with `Retry-After: 0`, which is no help.
        now + (demanded || Math.min(LIMIT_PAUSE_MS * 2 ** (host.pauses - 1), maxRetryDelayMs));
    }
    if (host.blockedUntil > now) {
      host.blockReason = 'rate-limited';
      this.#assertAvailable(host, hostname);
    }
    return { demanded, limited };
  }

  async #readBody(response: Response, url: string): Promise<string> {
    const limit = this.#options.maxResponseBytes;
    const tooLarge = () =>
      new DepCheckError('INVALID_RESPONSE', `Response from ${url} exceeds ${limit} bytes`);
    if (Number(response.headers.get('content-length') ?? 0) > limit) {
      await response.body?.cancel();
      throw tooLarge();
    }
    if (!response.body) return '';
    const decoder = new TextDecoder();
    let size = 0;
    let text = '';
    const reader = response.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) {
        await reader.cancel();
        throw tooLarge();
      }
      text += decoder.decode(value, { stream: true });
    }
    return text + decoder.decode();
  }
}

/** `fetch failed` hides the useful part of a network error in its cause. */
function describeCause(error: unknown): string {
  if (error instanceof Error && error.cause) return errorMessage(error.cause) || error.message;
  return errorMessage(error);
}
